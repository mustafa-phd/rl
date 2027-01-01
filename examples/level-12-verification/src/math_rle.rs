//! دوال الحساب الآمن والترميز (`u32` و`RLE`) وتطبيع المسافات (الدروس 12.1–12.2).

/// حساب نقطة المنتصف بين عددين من نوع `u32` دون أي خطر فيضان (`overflow`).
///
/// ```
/// assert_eq!(level_12_verification::safe_midpoint(u32::MAX - 2, u32::MAX), u32::MAX - 1);
/// assert_eq!(level_12_verification::safe_midpoint(10, 20), 15);
/// ```
pub fn safe_midpoint(left: u32, right: u32) -> u32 {
    if left <= right {
        left + (right - left) / 2
    } else {
        right + (left - right) / 2
    }
}

/// حصر القيمة داخل المجال `[lo, hi]` مع التحقق من الشرط المسبق `lo <= hi`.
///
/// ```
/// assert_eq!(level_12_verification::clamp_u32(0, 10, 20), 10);
/// assert_eq!(level_12_verification::clamp_u32(15, 10, 20), 15);
/// assert_eq!(level_12_verification::clamp_u32(99, 10, 20), 20);
/// ```
#[cfg_attr(kani, kani::requires(lo <= hi))]
#[cfg_attr(
    kani,
    kani::ensures(|&res| {
        res >= lo
            && res <= hi
            && ((val < lo && res == lo)
                || (val > hi && res == hi)
                || (val >= lo && val <= hi && res == val))
    })
)]
pub fn clamp_u32(val: u32, lo: u32, hi: u32) -> u32 {
    assert!(lo <= hi, "precondition violated: lo ({lo}) > hi ({hi})");
    if val < lo {
        lo
    } else if val > hi {
        hi
    } else {
        val
    }
}

/// خصم آمن بالتشبع (`saturating_sub`): لا يفيض أبدًا تحت الصفر.
pub fn saturating_discount(price: u32, discount: u32) -> u32 {
    price.saturating_sub(discount)
}

/// ترميز `u32` إلى 4 بايتات بترتيب Big-Endian.
pub fn encode_u32(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

/// فك ترميز 4 بايتات Big-Endian إلى `u32`.
pub fn decode_u32(bytes: [u8; 4]) -> u32 {
    u32::from_be_bytes(bytes)
}

/// تطبيع المسافات (دالة Idempotent: تطبيقها مرتين يعطي نفس نتيجة تطبيقها مرة واحدة).
pub fn normalize_spaces(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for (idx, word) in input.split_whitespace().enumerate() {
        if idx > 0 {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// أخطاء فك ترميز طول التكرار (`Run-Length Decoding`) المغلقة على الفشل.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RleDecodeError {
    /// تجاوز طول المخرجات المحسوب السقف المسموح به `max_output` قبل أي تخصيص على الكومة.
    OutputTooLarge { max_output: usize },
    /// فاض مجموع أطوال التكرار عن سعة `usize`.
    LengthOverflow,
}

impl core::fmt::Display for RleDecodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::OutputTooLarge { max_output } => {
                write!(
                    f,
                    "RLE decoded output exceeds max_output ({max_output} bytes)"
                )
            }
            Self::LengthOverflow => f.write_str("RLE decoded output length overflowed usize"),
        }
    }
}

impl core::error::Error for RleDecodeError {}

/// ترميز طول التكرار (Run-Length Encoding) لكتل حتى 255 عنصرًا متتاليًا.
///
/// ```
/// let raw = [1u8, 1, 1, 2, 2, 3];
/// let enc = level_12_verification::rle_encode(&raw);
/// assert_eq!(level_12_verification::rle_decode(&enc, raw.len()).unwrap(), raw);
/// ```
pub fn rle_encode(input: &[u8]) -> Vec<(u8, u8)> {
    let mut out = Vec::new();
    for &byte in input {
        match out.last_mut() {
            Some((val, cnt)) if *val == byte && *cnt < u8::MAX => *cnt += 1,
            _ => out.push((byte, 1)),
        }
    }
    out
}

/// فك ترميز طول التكرار (Run-Length Decoding) بسقف مخرجات صريح (`max_output`) مغلق على الفشل.
///
/// يجمع الطول الناتج أولًا بعملية `checked_add` ويرفض الفيضان ([`RleDecodeError::LengthOverflow`])
/// أو تجاوز السقف ([`RleDecodeError::OutputTooLarge`]) **قبل** أي تخصيص على الكومة لمنع قنابل فك الضغط.
pub fn rle_decode(encoded: &[(u8, u8)], max_output: usize) -> Result<Vec<u8>, RleDecodeError> {
    let total_len = encoded.iter().try_fold(0usize, |acc, &(_, cnt)| {
        let next = acc
            .checked_add(usize::from(cnt))
            .ok_or(RleDecodeError::LengthOverflow)?;
        if next > max_output {
            return Err(RleDecodeError::OutputTooLarge { max_output });
        }
        Ok(next)
    })?;
    let mut out = Vec::with_capacity(total_len);
    for &(val, cnt) in encoded {
        out.extend(core::iter::repeat_n(val, usize::from(cnt)));
    }
    Ok(out)
}
