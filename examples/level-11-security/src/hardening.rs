//! الدرس 11.2: دفاعات القنوات الجانبية، المقارنة ثابتة الزمن، وتصفير الأسرار.

use std::fmt;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// حاوية آمنة لبايتات سرّية تُصفَّر تلقائيًا عند انتهاء عمرها (`ZeroizeOnDrop`)
/// وتحجب محتواها تمامًا عند الطباعة التشخيصية (`Debug`).
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct SecretMaterial {
    bytes: Vec<u8>,
}

impl SecretMaterial {
    /// إنشاء حاوية سرّية من بايتات خام.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
        }
    }

    /// قراءة البايتات الخام عند الحاجة التشفيرية المباشرة فقط.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// طول السر بالبايتات.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// هل المخزن فارغ؟
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// مقارنة ثابتة الزمن مع سرّ آخر باستخدام `subtle::ConstantTimeEq`.
    pub fn ct_eq(&self, other: &Self) -> bool {
        constant_time_eq(&self.bytes, &other.bytes)
    }
}

impl fmt::Debug for SecretMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretMaterial([REDACTED])")
    }
}

/// مقارنة شريحتين بزمن ثابت عبر `subtle::ConstantTimeEq` لمنع تسريب التوقيت.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    bool::from(a.ct_eq(b))
}

/// التحقق من بصمة مفتاح عام مثبّتة (32 بايت) بزمن ثابت.
pub fn verify_pinned_fingerprint(expected: &[u8; 32], candidate: &[u8; 32]) -> bool {
    bool::from(expected.ct_eq(candidate))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_equality_handles_match_mismatch_and_length() {
        assert!(constant_time_eq(b"hmac-tag-01", b"hmac-tag-01"));
        assert!(!constant_time_eq(b"hmac-tag-01", b"hmac-tag-02"));
        assert!(!constant_time_eq(b"short", b"longer-slice"));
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
        assert!(secret.as_bytes().iter().all(|&b| b == 0));
    }
}
