//! الدرس 11.2: دفاعات القنوات الجانبية على مستوى المعالج، البحث ثابت الزمن في الجداول،
//! قناع حدود Spectre v1، التحقق من البصمات المثبّتة، وحاوية الأسرار المبنية مباشرةً على `zeroize::Zeroizing`.
//!
//! > **مرجعية البدائيات التشفيرية:** تعيش بدائيات التشفير الأساسية (`SecretKey` ثابت الطول 32 بايت
//! > و `constant_time_eq` العامة) في الحزمة المرجعية `examples/level-09-crypto-pqc` (`aead.rs`)،
//! > بينما تستخدم هذه الوحدة `subtle` و `zeroize::Zeroizing` مباشرةً لطبقة تحصين المستوى 11.

use std::fmt;
use std::hint::black_box;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, Zeroizing};

/// حاوية سرّية متغيرة الطول لبيانات الجلسات وسجلات المراقبة في المستوى 11،
/// مبنية مباشرةً على `zeroize::Zeroizing<Vec<u8>>` لتصفير الذاكرة والسعة الاحتياطية عند `Drop`
/// مع حجب محتواها بالكامل في `Debug` (بخلاف `SecretKey([u8; 32])` التشفيري في `level-09-crypto-pqc`).
#[derive(Zeroize)]
pub struct SecretMaterial {
    bytes: Zeroizing<Vec<u8>>,
}

impl SecretMaterial {
    /// إنشاء حاوية سرّية من بايتات خام مغلّفة بـ `Zeroizing`.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: Zeroizing::new(bytes.into()),
        }
    }

    /// قراءة البايتات الخام عند الحاجة التشفيرية المباشرة فقط.
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }

    /// طول السر بالبايتات.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// هل المخزن فارغ؟
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// مقارنة ثابتة الزمن مع سرّ آخر عبر `subtle::ConstantTimeEq` مباشرةً.
    pub fn ct_eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.as_slice().ct_eq(other.bytes.as_slice()))
    }
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMaterial([REDACTED])")
    }
}

/// التحقق من بصمة مفتاح عام مثبّتة (`Noise_IK` / TLS Pinning، بطول 32 بايت)
/// بزمن ثابت عبر `subtle::ConstantTimeEq` مباشرةً.
pub fn verify_pinned_fingerprint(expected: &[u8; 32], candidate: &[u8; 32]) -> bool {
    bool::from(expected.ct_eq(candidate))
}

/// بحث ثابت الزمن والكاش في جدول S-Box عبر `subtle::ConditionallySelectable`؛
/// يزور جميع الخانات دون فهرسة تعتمد على `secret_idx` (الدرس 11.2).
pub fn ct_lookup<const N: usize>(table: &[u8; N], secret_idx: usize) -> u8 {
    let target = secret_idx as u64;
    let mut out = 0u8;
    for (i, &val) in table.iter().enumerate() {
        let is_match = (i as u64).ct_eq(&target);
        out = u8::conditional_select(&out, &val, is_match);
    }
    out
}

/// قراءة محمية بقناع حدود ضد التنفيذ التخميني **Spectre v1** من مصفوفة بطول قوة للعدد 2 (الدرس 11.2).
///
/// > **ملاحظة حدّية:** `black_box` تلميح تعليمي للمُحسِّن؛ في المسارات الحرجة إنتاجيًا يُدمج مع `lfence`/`csdb`.
pub fn spectre_safe_get(buf: &[u8; 8], idx: usize) -> Option<u8> {
    if idx >= buf.len() {
        return None;
    }
    Some(buf[black_box(idx & (buf.len() - 1))])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_lookup_and_spectre_safe_get_enforce_constant_access_and_bounds() {
        let sbox = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
        assert_eq!(ct_lookup(&sbox, 0), 0x63);
        assert_eq!(ct_lookup(&sbox, 3), 0x7B);
        assert_eq!(ct_lookup(&sbox, 7), 0xC5);
        assert_eq!(ct_lookup(&sbox, 99), 0);

        assert_eq!(spectre_safe_get(&sbox, 0), Some(0x63));
        assert_eq!(spectre_safe_get(&sbox, 7), Some(0xC5));
        assert_eq!(spectre_safe_get(&sbox, 8), None);
        assert_eq!(spectre_safe_get(&sbox, usize::MAX), None);
    }

    #[test]
    fn pinned_fingerprint_verification_is_exact() {
        let expected = [0xABu8; 32];
        let mut tampered = expected;
        tampered[31] ^= 0x01;

        assert!(verify_pinned_fingerprint(&expected, &expected));
        assert!(!verify_pinned_fingerprint(&expected, &tampered));
    }

    #[test]
    fn secret_material_redacts_debug_and_zeroizes() {
        let mut secret = SecretMaterial::from_bytes(b"top-secret-session-key".to_vec());
        let same = SecretMaterial::from_bytes(b"top-secret-session-key".to_vec());
        let diff = SecretMaterial::from_bytes(b"other-session-key-0000".to_vec());

        assert!(secret.ct_eq(&same));
        assert!(!secret.ct_eq(&diff));
        assert!(!secret.is_empty());
        assert_eq!(secret.len(), 22);

        let rendered = format!("{secret:?}");
        assert_eq!(rendered, "SecretMaterial([REDACTED])");
        assert!(!rendered.contains("top-secret"));

        secret.zeroize();
        // `Vec::zeroize` wipes the buffer and spare capacity, then calls `Vec::clear()`,
        // leaving `as_bytes()` empty (so `iter().all(...)` would be vacuously true).
        assert!(secret.is_empty());
        assert_eq!(secret.len(), 0);

        let mut fixed = [0xAAu8, 0xBB, 0xCC, 0xDD];
        Zeroize::zeroize(&mut fixed);
        assert_eq!(fixed.len(), 4);
        assert_eq!(fixed, [0u8; 4]);
    }
}
