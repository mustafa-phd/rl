//! بدائيات ترميز وفك ترميز `Base64` و `Base64url` غير المبطَّن (RFC 4648) و `hex`.

use crate::PrimitiveError;
use base64ct::{Base64, Base64UrlUnpadded, Encoding};
use sha2::{Digest, Sha256};
use stack_buf_primitives::FixedAscii;
pub use stack_buf_primitives::{hex_digit_value, is_lower_hex_len, is_non_zero_lower_hex};

#[inline]
const fn lower_hex_nibble(nibble: u8) -> u8 {
    let n = nibble & 0x0F;
    if n < 10 { b'0' + n } else { b'a' + (n - 10) }
}

/// يرمّز شريحة بايتات بترميز `Base64` القياسي المبطَّن (RFC 4648 §4).
pub fn base64_encode(input: &[u8]) -> String {
    Base64::encode_string(input)
}

/// يفك ترميز كتلة `Base64` قياسية مبطَّنة (RFC 4648 §4) مباشرةً إلى المخزن `dst`.
pub fn base64_decode_into<'a>(input: &[u8], dst: &'a mut [u8]) -> Result<&'a [u8], PrimitiveError> {
    Base64::decode(input, dst).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يرمّز شريحة بايتات إلى سلسلة ست عشرية صغيرة الأحرف (`lowercase hex`) مباشرةً في المخزن `dst` دون أي تخصيص كومة.
pub fn hex_encode_into<'a>(bytes: &[u8], dst: &'a mut [u8]) -> Result<&'a str, PrimitiveError> {
    let required = bytes
        .len()
        .checked_mul(2)
        .ok_or(PrimitiveError::MalformedToken)?;
    let out = dst
        .get_mut(..required)
        .ok_or(PrimitiveError::MalformedToken)?;
    for (&b, [hi, lo]) in bytes.iter().zip(out.as_chunks_mut::<2>().0) {
        *hi = lower_hex_nibble(b >> 4);
        *lo = lower_hex_nibble(b);
    }
    std::str::from_utf8(out).map_err(|_| PrimitiveError::MalformedToken)
}

/// يرمّز شريحة بايتات إلى سلسلة ست عشرية صغيرة الأحرف (`lowercase hex`) بسعة محصورة وقابلة للفشل
/// عبر `checked_mul(2)` و `String::try_reserve_exact` دون أي `expect()` أو إنهاء مفاجئ عند نفاد الذاكرة.
pub fn try_hex_encode(bytes: &[u8]) -> Result<String, PrimitiveError> {
    let cap = bytes
        .len()
        .checked_mul(2)
        .ok_or(PrimitiveError::MalformedToken)?;
    let mut out = String::new();
    out.try_reserve_exact(cap)
        .map_err(|_| PrimitiveError::MalformedToken)?;
    for &b in bytes {
        out.push(lower_hex_nibble(b >> 4) as char);
        out.push(lower_hex_nibble(b) as char);
    }
    Ok(out)
}

/// يرمّز شريحة بايتات إلى سلسلة ست عشرية صغيرة الأحرف (`lowercase hex`) بسعة محصورة وقابلة للفشل.
///
/// يمرّر الخطأ بفشل مغلق عبر [`try_hex_encode`] دون أي ابتلاع صامت؛ للترميز دون تخصيص كومة استخدم [`hex_encode_into`].
pub fn hex_encode(bytes: &[u8]) -> Result<String, PrimitiveError> {
    try_hex_encode(bytes)
}

/// يحسب بصمة `SHA-256` ست عشرية صغيرة الأحرف داخل مصفوفة مكدّسية `[u8; 64]` بصفر تخصيص كومة.
pub fn sha256_hex_bytes(data: &[u8]) -> [u8; 64] {
    let digest: [u8; 32] = Sha256::digest(data).into();
    *FixedAscii::<64>::from_lower_hex(&digest).as_bytes()
}

/// يحسب بصمة `SHA-256` ست عشرية صغيرة الأحرف (64 محرفًا) كـ `String`.
pub fn sha256_hex(data: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(data).into();
    FixedAscii::<64>::from_lower_hex(&digest)
        .as_str()
        .to_owned()
}

/// يفك ترميز سلسلة ست عشرية بطول دقيق `2 * N` إلى مصفوفة ثابتة `[u8; N]`.
pub fn hex_decode_fixed<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let expected_len = N.checked_mul(2)?;
    let bytes = hex.as_bytes();
    if bytes.len() != expected_len {
        return None;
    }
    let (pairs, remainder) = bytes.as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    let mut out = [0u8; N];
    for (slot, &[hi, lo]) in out.iter_mut().zip(pairs) {
        *slot = (hex_digit_value(hi)? << 4) | hex_digit_value(lo)?;
    }
    Some(out)
}

/// يحسب الطول الدقيق بالبايتات لترميز `Base64url` غير المبطَّن (RFC 4648 §5) لمدخل بطول `input_len`،
/// أو يعيد `None` عند فيضان الحساب ضمن `usize`.
pub const fn base64url_encoded_len(input_len: usize) -> Option<usize> {
    let full_chunks = input_len / 3;
    let rem_len = match input_len % 3 {
        0 => 0,
        1 => 2,
        _ => 3,
    };
    match full_chunks.checked_mul(4) {
        Some(base) => base.checked_add(rem_len),
        None => None,
    }
}

/// يحسب الطول المفكوك الدقيق بالبايتات لسلسلة `Base64url` غير مبطَّنة بطول `b64_len`،
/// أو يعيد `None` عندما يكون `b64_len % 4 == 1` (طول مستحيل في Base64url).
pub(crate) const fn base64url_decoded_len_exact(b64_len: usize) -> Option<usize> {
    let rem = b64_len % 4;
    if rem == 1 {
        return None;
    }
    let tail = match rem {
        0 => 0,
        2 => 1,
        _ => 2,
    };
    Some((b64_len / 4) * 3 + tail)
}

/// يرمّز شريحة بايتات بترميز `Base64url` غير مبطَّن (RFC 4648 §5) مباشرةً إلى المخزن `dst` دون تخصيص.
pub fn base64url_encode_into<'a>(
    input: &[u8],
    dst: &'a mut [u8],
) -> Result<&'a str, PrimitiveError> {
    Base64UrlUnpadded::encode(input, dst).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يرمّز شريحة بايتات بترميز `Base64url` دون حشو (`=` غير مسموح) وفق RFC 4648 §5.
pub fn base64url_encode(input: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(input)
}

/// يفك ترميز نص `Base64url` غير مبطَّن بصرامة (يرفض الحشو والأحرف غير القياسية والبتات الزائدة غير الصفرية).
pub fn base64url_decode(input: &str) -> Result<Vec<u8>, PrimitiveError> {
    Base64UrlUnpadded::decode_vec(input).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يفك ترميز نص `Base64url` غير مبطَّن (RFC 4648 §5) مباشرةً إلى المخزن `dst` دون أي تخصيص كومة.
pub fn base64url_decode_into<'a>(
    input: &str,
    dst: &'a mut [u8],
) -> Result<&'a [u8], PrimitiveError> {
    Base64UrlUnpadded::decode(input, dst).map_err(|_| PrimitiveError::InvalidBase64Url)
}

/// يتحقق بصرامة من صلاحية نص `Base64url` غير مبطَّن وفق RFC 4648 §5 (يرفض الحشو والأحرف غير القياسية
/// والبتات الزائدة غير الصفرية) على كتل مكدسية دون أي تخصيص كومة، ويعيد الطول المفكوك بالبايتات.
pub fn base64url_decoded_len_validated(input: &str) -> Result<usize, PrimitiveError> {
    if input.is_empty() {
        return Ok(0);
    }
    if input.len() % 4 == 1 {
        return Err(PrimitiveError::InvalidBase64Url);
    }
    const CHUNK_B64_LEN: usize = 64;
    const CHUNK_RAW_LEN: usize = 48;
    let mut scratch = [0u8; CHUNK_RAW_LEN];
    let mut total_decoded = 0usize;
    let mut rest = input.as_bytes();

    while rest.len() >= CHUNK_B64_LEN {
        let (chunk, tail) = rest.split_at(CHUNK_B64_LEN);
        let decoded = Base64UrlUnpadded::decode(chunk, &mut scratch)
            .map_err(|_| PrimitiveError::InvalidBase64Url)?;
        total_decoded += decoded.len();
        rest = tail;
    }

    if !rest.is_empty() {
        let decoded = Base64UrlUnpadded::decode(rest, &mut scratch)
            .map_err(|_| PrimitiveError::InvalidBase64Url)?;
        total_decoded += decoded.len();
    }

    Ok(total_decoded)
}

/// يفك ترميز نص `Base64url` غير مبطَّن بطول ثابت `N` على المكدس دون أي تخصيص كومة وبزمن `O(1)` عند رفض الطول.
///
/// - عند تطابق الطول (`base64url_encoded_len(N) == Some(input.len())`): يفك الترميز بصرامة عبر `base64ct`
///   ويرفض الأحرف غير القياسية أو الحشو أو البتات الزائدة غير الصفرية بـ [`PrimitiveError::InvalidBase64Url`].
/// - عند عدم تطابق الطول: يرفض فورًا بزمن `O(1)` دون مسح المدخل، فيعيد
///   [`PrimitiveError::InvalidBase64Url`] عندما يكون `input.len() % 4 == 1` (طول مستحيل في Base64url)،
///   ويحسب `actual` جبريًا ليعيد [`PrimitiveError::InvalidBase64UrlLength`] لبقية الأطوال المخالفة
///   (لذلك فإن `"AB"` بطول `2` مع `N = 32` يعيد `InvalidBase64UrlLength { expected: 32, actual: 1 }`
///   عمدًا دون مسح محتوى السلسلة).
pub fn base64url_decode_fixed<const N: usize>(input: &str) -> Result<[u8; N], PrimitiveError> {
    if base64url_encoded_len(N) == Some(input.len()) {
        let mut out = [0u8; N];
        let decoded = Base64UrlUnpadded::decode(input, &mut out)
            .map_err(|_| PrimitiveError::InvalidBase64Url)?;
        debug_assert_eq!(decoded.len(), N);
        return Ok(out);
    }

    let rem = input.len() % 4;
    if rem == 1 {
        return Err(PrimitiveError::InvalidBase64Url);
    }

    let actual = (input.len() / 4) * 3
        + match rem {
            0 => 0,
            2 => 1,
            _ => 2,
        };
    Err(PrimitiveError::InvalidBase64UrlLength {
        expected: N,
        actual,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_encoded_len_handles_normal_sizes_and_overflow() {
        assert_eq!(base64url_encoded_len(0), Some(0));
        assert_eq!(base64url_encoded_len(1), Some(2));
        assert_eq!(base64url_encoded_len(2), Some(3));
        assert_eq!(base64url_encoded_len(3), Some(4));
        assert_eq!(base64url_encoded_len(32), Some(43));
        assert_eq!(base64url_encoded_len(64), Some(86));

        // حدود الفيضان: القيمة القصوى الممكنة وما بعدها مباشرةً بالإضافة إلى usize::MAX
        let max_safe = (usize::MAX / 4) * 3;
        assert!(base64url_encoded_len(max_safe).is_some());
        assert_eq!(base64url_encoded_len(max_safe + 3), None);
        assert_eq!(base64url_encoded_len(usize::MAX), None);
    }

    #[test]
    fn hex_encode_and_decode_fixed_cover_boundaries_and_invalid_inputs() {
        assert_eq!(try_hex_encode(&[]), Ok(String::new()));
        assert_eq!(
            try_hex_encode(&[0x00, 0x0f, 0xa5, 0xff]),
            Ok(String::from("000fa5ff"))
        );
        assert_eq!(hex_encode(&[]), Ok(String::new()));
        assert_eq!(
            hex_encode(&[0x00, 0x0f, 0xa5, 0xff]),
            Ok(String::from("000fa5ff"))
        );

        assert_eq!(hex_decode_fixed::<0>(""), Some([]));
        assert_eq!(hex_decode_fixed::<0>("00"), None);
        assert_eq!(
            hex_decode_fixed::<4>("000fA5Ff"),
            Some([0x00, 0x0f, 0xa5, 0xff])
        );
        assert_eq!(hex_decode_fixed::<4>("000fa5f"), None);
        assert_eq!(hex_decode_fixed::<4>("000fa5ff00"), None);
        assert_eq!(hex_decode_fixed::<4>("000fa5fg"), None);

        let mut dst = [0u8; 8];
        assert_eq!(
            hex_encode_into(&[0xde, 0xad, 0xbe, 0xef], &mut dst),
            Ok("deadbeef")
        );
        let mut short_dst = [0u8; 7];
        assert_eq!(
            hex_encode_into(&[0xde, 0xad, 0xbe, 0xef], &mut short_dst),
            Err(PrimitiveError::MalformedToken)
        );

        assert!(is_lower_hex_len("00", 2));
        assert!(is_lower_hex_len("0123456789abcdef", 16));
        assert!(!is_lower_hex_len("0123456789abcdeF", 16));
        assert!(!is_lower_hex_len("000", 2));
        assert!(is_non_zero_lower_hex("0001", 4));
        assert!(!is_non_zero_lower_hex("0000", 4));
        assert!(!is_non_zero_lower_hex("000A", 4));

        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            &sha256_hex_bytes(b"abc"),
            b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn base64url_encode_into_writes_without_padding_and_rejects_short_dst() {
        let input = b"typestate-token";
        let needed = base64url_encoded_len(input.len()).unwrap();
        let mut buf = [0u8; 64];
        let encoded = base64url_encode_into(input, &mut buf[..needed]).unwrap();
        assert_eq!(encoded, base64url_encode(input));
        assert!(!encoded.contains('='));

        let mut short_buf = [0u8; 4];
        assert_eq!(
            base64url_encode_into(input, &mut short_buf),
            Err(PrimitiveError::InvalidBase64Url)
        );
    }
}
