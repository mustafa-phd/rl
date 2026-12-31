//! بصمة أو تجزئة ثابتة الزمن بطول 32 بايت (`CtDigest32`).

use std::fmt;
use std::hash::{Hash, Hasher};
use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// بصمة أو تجزئة بطول 32 بايت (`HMAC-SHA256` / `SHA-256`) تُصفَّر تلقائيًا عند التحرير (`ZeroizeOnDrop`)،
/// وتحجب محتواها في `Debug`، وتنفّذ `PartialEq` حصريًا عبر [`ConstantTimeEq`]، ولا تنفّذ `Clone`
/// لحماية الملكية الأحادية للمادة السرية في الذاكرة:
///
/// ```compile_fail,E0599
/// use secret_primitives::CtDigest32;
///
/// let digest = CtDigest32::new([0xAA; 32]);
/// // ❌ خطأ ترجمة E0599: CtDigest32 لا ينفّذ Clone لمنع استنساخ البصمات المصفَّرة في الذاكرة
/// let _dup = digest.clone();
/// ```
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct CtDigest32 {
    bytes: [u8; 32],
}

impl CtDigest32 {
    /// ينشئ بصمة ثابتة الزمن بطول 32 بايت.
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self { bytes }
    }

    /// يهيّئ `[0u8; 32]` في الموضع ويملؤه مباشرةً دون إنشاء نسخة وسطية غير مصفَّرة على المكدس.
    pub fn from_writer(fill: impl FnOnce(&mut [u8; 32])) -> Self {
        let mut digest = Self { bytes: [0u8; 32] };
        fill(&mut digest.bytes);
        digest
    }

    /// يعير مصفوفة البصمة بطول 32 بايت.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// يعير شريحة البصمة.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl From<[u8; 32]> for CtDigest32 {
    fn from(bytes: [u8; 32]) -> Self {
        Self::new(bytes)
    }
}

impl ConstantTimeEq for CtDigest32 {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.bytes.ct_eq(&other.bytes)
    }
}

impl PartialEq for CtDigest32 {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.ct_eq(other))
    }
}

impl Eq for CtDigest32 {}

impl Hash for CtDigest32 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.bytes.hash(state);
    }
}

impl fmt::Debug for CtDigest32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CtDigest32([REDACTED])")
    }
}
