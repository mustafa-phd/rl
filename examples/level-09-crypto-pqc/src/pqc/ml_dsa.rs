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
