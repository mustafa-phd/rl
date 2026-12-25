#![no_std]
#![forbid(unsafe_code)]

//! بدائيات مجاميع التدقيق (`CRC-32`) لبيئات `#![no_std]` بصفر اعتماديات خارجية
//! وتحت `#![forbid(unsafe_code)]`.
//!
//! توفّر هذه الحزمة مصدر الحقيقة الوحيد لحساب `CRC-32` القياسي وفق **IEEE 802.3**
//! (متعددة الحدود المنعكسة `0xEDB8_8320`، القيمة الابتدائية `0xFFFF_FFFF`، والقلب الختامي `XOR 0xFFFF_FFFF`)
//! المستخدم في:
//! - تأطير سجلات الكتابة المسبقة ونقاط التحقّق في `level-04-tokio` (`WAL` / `DJOB0003`)،
//! - التحقّق من سلامة مقاطع صور `PNG` في `level-06-web-security`.
//!
//! جميع الدوال صديقة لـ `const` وصفرية التخصيص وتعتمد على جدول بحث من 256 مدخلًا محسوب وقت الترجمة.

/// متعددة الحدود المنعكسة لمعيار **IEEE 802.3 CRC-32** (`0xEDB8_8320`).
pub const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

const CRC32_IEEE_INIT: u32 = 0xFFFF_FFFF;

const fn make_crc32_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32_IEEE_TABLE: [u32; 256] = make_crc32_table(CRC32_IEEE_POLY);

/// حاسب تدريجي (Streaming) لمجموع التدقيق `CRC-32` وفق معيار IEEE 802.3 (`0xEDB8_8320`).
///
/// يتيح تحديث المجموع عبر عدة شرائح متتالية دون تخصيص ذاكرة، ويدعم التقييم وقت الترجمة (`const`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Crc32Ieee {
    state: u32,
}

impl Crc32Ieee {
    /// يُنشئ حاسب `CRC-32` (IEEE 802.3) جديدًا بالحالة الابتدائية القياسية.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: CRC32_IEEE_INIT,
        }
    }

    /// يُغذّي الحاسب بشريحة بايتات إضافية.
    pub const fn update(&mut self, bytes: &[u8]) {
        let mut crc = self.state;
        let mut i = 0;
        while i < bytes.len() {
            let idx = ((crc ^ (bytes[i] as u32)) & 0xFF) as usize;
            crc = (crc >> 8) ^ CRC32_IEEE_TABLE[idx];
            i += 1;
        }
        self.state = crc;
    }

    /// يُنهي الحساب ويُعيد قيمة `CRC-32` النهائية (بعد `XOR 0xFFFF_FFFF`).
    #[must_use]
    pub const fn finalize(self) -> u32 {
        !self.state
    }
}

impl Default for Crc32Ieee {
    fn default() -> Self {
        Self::new()
    }
}

/// يحسب مجموع التدقيق `CRC-32` القياسي وفق IEEE 802.3 (`0xEDB8_8320`) لشريحة بايتات واحدة
/// باستخدام جدول بحث محسوب وقت الترجمة (`const`-friendly، صفري التخصيص).
#[must_use]
pub const fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut hasher = Crc32Ieee::new();
    hasher.update(bytes);
    hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// تنفيذ مرجعي بت-ببت للتحقّق التفاضلي من جدول البحث المحسوب وقت الترجمة.
    fn crc32_ieee_bitwise_ref(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (CRC32_IEEE_POLY & mask);
            }
        }
        !crc
    }

    #[test]
    fn standard_ieee_test_vectors() {
        // متجه الاختبار القياسي وفق IEEE 802.3 / ISO 3309 / RFC 1952 (GZIP) / PNG
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b"IEND"), 0xAE42_6082);
        assert_eq!(crc32_ieee(&[0x00]), 0xD202_EF8D);
        assert_eq!(crc32_ieee(&[0xFF]), 0xFF00_0000);
        assert_eq!(
            crc32_ieee(b"The quick brown fox jumps over the lazy dog"),
            0x414F_A339
        );
    }

    #[test]
    fn const_eval_works_at_compile_time() {
        const EMPTY_CRC: u32 = crc32_ieee(b"");
        const CHECK_VALUE: u32 = crc32_ieee(b"123456789");
        const PNG_IEND_CRC: u32 = crc32_ieee(b"IEND");

        assert_eq!(EMPTY_CRC, 0x0000_0000);
        assert_eq!(CHECK_VALUE, 0xCBF4_3926);
        assert_eq!(PNG_IEND_CRC, 0xAE42_6082);
    }

    #[test]
    fn streaming_updates_match_one_shot_across_all_splits() {
        let input = b"123456789";
        let expected = crc32_ieee(input);
        assert_eq!(expected, 0xCBF4_3926);

        for split in 0..=input.len() {
            let mut hasher = Crc32Ieee::default();
            hasher.update(&input[..split]);
            hasher.update(&[]);
            hasher.update(&input[split..]);
            assert_eq!(hasher.finalize(), expected, "mismatch at split={split}");
        }

        // تحديث بايت ببايت مع أخذ لقطة متوسطة بفضل Copy
        let mut by_byte = Crc32Ieee::new();
        for &b in input {
            by_byte.update(&[b]);
        }
        assert_eq!(by_byte.finalize(), expected);
        assert_eq!(by_byte.finalize(), expected);
    }

    #[test]
    fn table_implementation_matches_bitwise_reference() {
        for byte in 0u8..=u8::MAX {
            let slice = [byte];
            assert_eq!(
                crc32_ieee(&slice),
                crc32_ieee_bitwise_ref(&slice),
                "single-byte mismatch for {byte:#04x}"
            );
        }

        let mut payload = [0u8; 257];
        for (idx, slot) in payload.iter_mut().enumerate() {
            *slot = ((idx * 37 + 13) & 0xFF) as u8;
        }
        assert_eq!(crc32_ieee(&payload), crc32_ieee_bitwise_ref(&payload));
    }
}
