//! مفتاح تحقق عام `Ed25519` موحَّد ومحقَّق قياسيًا (`CanonicalEd25519Key`) وفق RFC 8032.
//!
//! يفرض هذا النوع المشترك مرة واحدة عند البناء:
//! - التمثيل القياسي للإحداثي `y < p` (`p = 2^255 - 19`)،
//! - صلاحية النقطة على منحنى `Ed25519` عبر `VerifyingKey::from_bytes`،
//! - رفض نقاط الرتبة الضعيفة (`!verifying_key.is_weak()`).

use ed25519_dalek::VerifyingKey;
use thiserror::Error;

/// أخطاء التحقق من مفتاح عام `Ed25519` قياسي وقوي.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum Ed25519KeyError {
    /// تمثيل الإحداثي `y` غير قياسي (`y >= 2^255 - 19`).
    #[error("Ed25519 public key encoding is non-canonical (y >= p)")]
    NonCanonicalEncoding,
    /// البايتات لا تمثّل نقطة صالحة على منحنى `Ed25519`.
    #[error("Ed25519 public key bytes do not decode to a valid curve point")]
    InvalidCurvePoint,
    /// النقطة ذات رتبة صغيرة/ضعيفة (`verifying_key.is_weak()`).
    #[error("Ed25519 public key is a weak low-order point")]
    WeakKey,
}

fn is_canonical_ed25519_y(bytes: &[u8; 32]) -> bool {
    // في Ed25519 (RFC 8032)، الإحداثي y بترميز little-endian (مع تجاهل بت الإشارة 255)
    // يجب أن يكون أصغر تمامًا من p = 2^255 - 19 (= [0xed, 0xff, ..., 0xff, 0x7f]).
    let top = bytes[31] & 0x7f;
    if top < 0x7f {
        return true;
    }
    if bytes[1..31].iter().any(|&b| b != 0xff) {
        return true;
    }
    bytes[0] < 0xed
}

/// مفتاح تحقق عام `Ed25519` محقَّق قياسيًا (`y < p`) وغير ضعيف (`!is_weak()`).
///
/// الحقول خاصة لمنع تجاوز التحقق عبر بناء حرفي مباشر:
///
/// ```compile_fail,E0451
/// use ed25519_dalek::SigningKey;
/// use token_primitives::CanonicalEd25519Key;
///
/// let sk = SigningKey::from_bytes(&[0x11; 32]);
/// // ❌ خطأ ترجمة E0451: حقول CanonicalEd25519Key خاصة ولا يمكن بناؤها مباشرة
/// let _forged = CanonicalEd25519Key {
///     bytes: [0xFF; 32],
///     verifying_key: sk.verifying_key(),
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalEd25519Key {
    bytes: [u8; 32],
    verifying_key: VerifyingKey,
}

impl CanonicalEd25519Key {
    /// يحلّل 32 بايت خام لمفتاح عام `Ed25519` ويتحقق من التمثيل القياسي `y < p`
    /// وصلاحية النقطة وعدم ضعف رتبتها (`!is_weak()`).
    pub fn try_from_bytes(bytes: &[u8; 32]) -> Result<Self, Ed25519KeyError> {
        if !is_canonical_ed25519_y(bytes) {
            return Err(Ed25519KeyError::NonCanonicalEncoding);
        }
        let verifying_key =
            VerifyingKey::from_bytes(bytes).map_err(|_| Ed25519KeyError::InvalidCurvePoint)?;
        if verifying_key.is_weak() {
            return Err(Ed25519KeyError::WeakKey);
        }
        Ok(Self {
            bytes: *bytes,
            verifying_key,
        })
    }

    /// يتحقق من [`VerifyingKey`] قائم (التمثيل القياسي `y < p` وعدم الضعف `!is_weak()`).
    pub fn try_from_verifying_key(verifying_key: VerifyingKey) -> Result<Self, Ed25519KeyError> {
        let bytes = *verifying_key.as_bytes();
        if !is_canonical_ed25519_y(&bytes) {
            return Err(Ed25519KeyError::NonCanonicalEncoding);
        }
        if verifying_key.is_weak() {
            return Err(Ed25519KeyError::WeakKey);
        }
        Ok(Self {
            bytes,
            verifying_key,
        })
    }

    /// يعيد بايتات المفتاح العام المضغوطة القياسية (32 بايت).
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// يعيد مرجعًا لمفتاح التحقق المفكوك `Ed25519`.
    pub const fn verifying_key(&self) -> &VerifyingKey {
        &self.verifying_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn accepts_valid_ed25519_verifying_key_and_bytes() {
        let sk = SigningKey::from_bytes(&[0x42; 32]);
        let vk = sk.verifying_key();

        let from_vk = CanonicalEd25519Key::try_from_verifying_key(vk).unwrap();
        let from_bytes = CanonicalEd25519Key::try_from_bytes(vk.as_bytes()).unwrap();

        assert_eq!(from_vk, from_bytes);
        assert_eq!(from_vk.as_bytes(), vk.as_bytes());
        assert_eq!(from_vk.verifying_key(), &vk);
    }

    #[test]
    fn rejects_non_canonical_y_at_and_above_prime() {
        // y = p = 2^255 - 19
        let mut prime = [0xffu8; 32];
        prime[0] = 0xed;
        prime[31] = 0x7f;
        assert_eq!(
            CanonicalEd25519Key::try_from_bytes(&prime),
            Err(Ed25519KeyError::NonCanonicalEncoding)
        );
        // Same y = p with sign bit set
        let mut prime_signed = prime;
        prime_signed[31] = 0xff;
        assert_eq!(
            CanonicalEd25519Key::try_from_bytes(&prime_signed),
            Err(Ed25519KeyError::NonCanonicalEncoding)
        );
        // All 0xFF
        assert_eq!(
            CanonicalEd25519Key::try_from_bytes(&[0xff; 32]),
            Err(Ed25519KeyError::NonCanonicalEncoding)
        );
    }

    #[test]
    fn rejects_weak_low_order_points() {
        // Order-4 / identity small-order points
        let identity = [
            1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0,
        ];
        assert_eq!(
            CanonicalEd25519Key::try_from_bytes(&identity),
            Err(Ed25519KeyError::WeakKey)
        );
        let weak_vk = VerifyingKey::from_bytes(&identity).unwrap();
        assert_eq!(
            CanonicalEd25519Key::try_from_verifying_key(weak_vk),
            Err(Ed25519KeyError::WeakKey)
        );
        assert_eq!(
            CanonicalEd25519Key::try_from_bytes(&[0u8; 32]),
            Err(Ed25519KeyError::WeakKey)
        );
    }
}
