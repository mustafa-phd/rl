#![no_std]
#![forbid(unsafe_code)]

//! بدائيات مجاميع التدقيق (`CRC-32`) لبيئات `#![no_std]` بصفر اعتماديات خارجية
//! وتحت `#![forbid(unsafe_code)]`.
//!
//! توفّر هذه الحزمة مصدر الحقيقة الوحيد لحساب `CRC-32` القياسي وفق **IEEE 802.3**
//! (متعددة الحدود المنعكسة `0xEDB8_8320`، القيمة الابتدائية `0xFFFF_FFFF`، والقلب الختامي `XOR 0xFFFF_FFFF`)
//! المستخدم في:
//! - تأطير سجلات الكتابة المسبقة ونقاط التحقّق في `level-04-tokio` (`WAL` / `DJOB0003`)،
//! - التحقّق من سلامة مقاطع صور `PNG` في `media-primitives` و`level-06-web-security`.
//!
//! جميع الدوال صديقة لـ `const` وصفرية التخصيص وتعتمد على جدول بحث من 256 مدخلًا محسوب وقت الترجمة.

/// متعددة الحدود المنعكسة لمعيار **IEEE 802.3 CRC-32** (`0xEDB8_8320`).
pub const CRC32_IEEE_POLY: u32 = 0xEDB8_8320;

const CRC32_IEEE_INIT: u32 = 0xFFFF_FFFF;

const fn make_crc32_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0;
    let mut rest = table.as_mut_slice();
    while let Some((slot, tail)) = rest.split_first_mut() {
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
        *slot = crc;
        rest = tail;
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
        let mut rest = bytes;
        while let Some((&byte, tail)) = rest.split_first() {
            let idx = ((crc ^ (byte as u32)) & 0xFF) as usize;
            #[expect(
                clippy::indexing_slicing,
                reason = "idx is masked with & 0xFF so it is statically in 0..256 for [u32; 256] inside const fn"
            )]
            {
                crc = (crc >> 8) ^ CRC32_IEEE_TABLE[idx];
            }
            rest = tail;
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
#[path = "lib_tests.rs"]
mod tests;
