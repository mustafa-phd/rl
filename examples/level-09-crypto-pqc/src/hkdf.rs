//! وحدة `HKDF-SHA256` (RFC 5869) داخلية موحَّدة للحزمة (`aead` و`pqc`) مبنية مباشرة فوق
//! `hmac::Hmac<sha2::Sha256>` مع تصفير تلقائي لمفتاح `PRK` عند الإسقاط (`ZeroizeOnDrop`)
//! وصفر تخصيص على الكومة.

use hmac::{Hmac, KeyInit, Mac, digest::FixedOutput};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// خطأ داخلي في عمليات استخلاص أو توسعة `HKDF-SHA256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HkdfError;

/// مفتاح شبه عشوائي (`PRK` — 32 بايت) ناتج عن مرحلة `HKDF-Extract` وفق RFC 5869،
/// يُصفَّر تلقائيًا عند الخروج من النطاق عبر [`ZeroizeOnDrop`].
#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct Prk([u8; 32]);

impl Prk {
    /// ينفّذ مرحلة `HKDF-Extract` (`PRK = HMAC-SHA256(salt, ikm_chunks...)`)
    /// بتدفّق مباشر لشرائح `IKM` دون مخزن وسيط أو تخصيص على الكومة.
    pub(crate) fn extract(salt: &[u8], ikm_chunks: &[&[u8]]) -> Result<Self, HkdfError> {
        let mut prk = Self([0u8; 32]);
        let mut mac = Hmac::<Sha256>::new_from_slice(salt).map_err(|_| HkdfError)?;
        for chunk in ikm_chunks {
            mac.update(chunk);
        }
        FixedOutput::finalize_into(mac, (&mut prk.0).into());
        Ok(prk)
    }

    /// ينفّذ مرحلة `HKDF-Expand` لكتلة واحدة (`T(1)` بطول 32 بايت وفق RFC 5869):
    /// `OKM = HMAC-SHA256(PRK, info_chunks... || 0x01)` ويكتب الناتج مباشرةً في `out`.
    pub(crate) fn expand_into(
        &self,
        info_chunks: &[&[u8]],
        out: &mut [u8; 32],
    ) -> Result<(), HkdfError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.0).map_err(|_| HkdfError)?;
        for chunk in info_chunks {
            mac.update(chunk);
        }
        mac.update(&[0x01u8]);
        FixedOutput::finalize_into(mac, out.into());
        Ok(())
    }

    /// ينفّذ `HKDF-Expand` لكتلة واحدة ويقتطع أول `N` بايت (`N <= 32`) مباشرةً إلى `out`
    /// مع تصفير الكتلة المؤقتة (32 بايت) تلقائيًا عبر [`Zeroizing`].
    pub(crate) fn expand_truncated_into<const N: usize>(
        &self,
        info_chunks: &[&[u8]],
        out: &mut [u8; N],
    ) -> Result<(), HkdfError> {
        const {
            assert!(
                N <= 32,
                "single-block HKDF-SHA256 expand supports at most 32 bytes"
            );
        };
        let mut block = Zeroizing::new([0u8; 32]);
        self.expand_into(info_chunks, &mut block)?;
        out.copy_from_slice(&block[..N]);
        Ok(())
    }
}

#[cfg(test)]
#[path = "hkdf_tests.rs"]
mod tests;
