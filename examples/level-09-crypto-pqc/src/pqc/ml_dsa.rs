//! الدرس 9.3: التوقيع الرقمي ما بعد الكمّي بـ `ML-DSA-65` (FIPS 204) مع سياق فصل النطاق
//! وتصفير مفتاح التوقيع الموسَّع تلقائيًا (`ZeroizeOnDrop`).

use std::fmt;

pub use ml_dsa::{EncodedSignature, MlDsa65, Signature};
use ml_dsa::{ExpandedSigningKey, Generate, SigningKey, VerifyingKey, common::getrandom::SysRng};
use zeroize::ZeroizeOnDrop;

use super::kem_hybrid::PqcError;

/// حزمة توقيع رقمي ما بعد كمّي بـ `ML-DSA-65` (FIPS 204) تُصفّر مفتاح التوقيع الموسَّع
/// تلقائيًا عند الإسقاط (`ZeroizeOnDrop`) وتحجب المادة السرية في `Debug`.
#[derive(ZeroizeOnDrop)]
pub struct MlDsa65Signer {
    expanded: ExpandedSigningKey<MlDsa65>,
    #[zeroize(skip)]
    verifying_key: VerifyingKey<MlDsa65>,
}

impl fmt::Debug for MlDsa65Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MlDsa65Signer([REDACTED])")
    }
}

impl MlDsa65Signer {
    /// يولّد مفتاح توقيع `ML-DSA-65` جديدًا باستخدام عشوائية نظام التشغيل (`getrandom`).
    pub fn generate() -> Self {
        let sk = SigningKey::<MlDsa65>::generate();
        let expanded = ExpandedSigningKey::<MlDsa65>::from_seed(sk.as_seed());
        let verifying_key = expanded.verifying_key();
        Self {
            expanded,
            verifying_key,
        }
    }

    /// يعيد مرجعًا صفري النسخ للمفتاح العام للتحقق من التوقيعات دون استنساخ.
    pub fn verifying_key(&self) -> &VerifyingKey<MlDsa65> {
        &self.verifying_key
    }

    /// يوقّع رسالة بالوضع المُحصَّن (`FIPS 204 Hedged Mode`) عبر `SysRng` مع سياق فصل نطاق
    /// (`FIPS 204 Context` بحد أقصى 255 بايت).
    pub fn sign_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<MlDsa65>, PqcError> {
        if context.len() > 255 {
            return Err(PqcError::InvalidContextLength);
        }
        self.expanded
            .sign_randomized(message, context, &mut SysRng)
            .map_err(|_| PqcError::SigningFailed)
    }

    /// يوقّع رسالة بالوضع الحتمي (`Deterministic Mode`) للاستخدام في متجهات الاختبار المتكررة (`KATs`)
    /// أو البيئات عديمة `RNG` مع سياق فصل نطاق بحد أقصى 255 بايت.
    pub fn sign_deterministic_with_context(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<Signature<MlDsa65>, PqcError> {
        if context.len() > 255 {
            return Err(PqcError::InvalidContextLength);
        }
        self.expanded
            .sign_deterministic(message, context)
            .map_err(|_| PqcError::SigningFailed)
    }
}

/// يتحقق من توقيع `ML-DSA-65` لنفس الرسالة وسياق فصل النطاق.
pub fn verify_ml_dsa_65(
    vk: &VerifyingKey<MlDsa65>,
    message: &[u8],
    context: &[u8],
    signature: &Signature<MlDsa65>,
) -> bool {
    vk.verify_with_context(message, context, signature)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_dsa_65_signs_and_verifies_with_context_isolation() {
        let signer = MlDsa65Signer::generate();
        let vk = signer.verifying_key();

        let msg = b"release-manifest-v1";
        let ctx = b"firmware-sign-v1";
        let sig1 = signer.sign_with_context(msg, ctx).unwrap();
        let sig2 = signer.sign_with_context(msg, ctx).unwrap();

        assert!(verify_ml_dsa_65(vk, msg, ctx, &sig1));
        assert!(verify_ml_dsa_65(vk, msg, ctx, &sig2));
        assert_ne!(sig1.encode(), sig2.encode());
        assert!(!verify_ml_dsa_65(vk, b"release-manifest-v2", ctx, &sig1));
        assert!(!verify_ml_dsa_65(vk, msg, b"other-context", &sig1));

        let det1 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
        let det2 = signer.sign_deterministic_with_context(msg, ctx).unwrap();
        assert!(verify_ml_dsa_65(vk, msg, ctx, &det1));
        assert_eq!(det1.encode(), det2.encode());

        let too_long_ctx = [0xAAu8; 256];
        assert_eq!(
            signer.sign_with_context(msg, &too_long_ctx).unwrap_err(),
            PqcError::InvalidContextLength
        );
        assert_eq!(
            signer
                .sign_deterministic_with_context(msg, &too_long_ctx)
                .unwrap_err(),
            PqcError::InvalidContextLength
        );
    }

    #[test]
    fn ml_dsa_65_signer_redacts_debug_zeroizes_on_drop_and_borrows_verifying_key() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<MlDsa65Signer>();

        let signer = MlDsa65Signer::generate();
        assert_eq!(format!("{signer:?}"), "MlDsa65Signer([REDACTED])");

        let vk1 = signer.verifying_key();
        let vk2 = signer.verifying_key();
        assert!(std::ptr::eq(vk1, vk2));
    }
}
