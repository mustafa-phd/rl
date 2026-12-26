//! وحدة `HKDF-SHA256` (RFC 5869) داخلية موحَّدة للحزمة (`aead` و`pqc`) مبنية فوق
//! `hkdf 0.13` (`HkdfExtract<Sha256>` و`Hkdf<Sha256>`) مع تصفير تلقائي لمفتاح `PRK`
//! عند الإسقاط (`ZeroizeOnDrop` عبر ميزة `zeroize` في `hmac 0.13`) وصفر تخصيص على الكومة.

use hkdf::{Hkdf, HkdfExtract};
use sha2::Sha256;
use zeroize::{ZeroizeOnDrop, Zeroizing};

/// خطأ داخلي في عمليات استخلاص أو توسعة `HKDF-SHA256`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HkdfError;

/// مفتاح شبه عشوائي (`PRK` — 32 بايت) ناتج عن مرحلة `HKDF-Extract` وفق RFC 5869،
/// يُصفَّر تلقائيًا عند الخروج من النطاق عبر `Zeroizing<[u8; 32]>` وتُفوَّض عمليات
/// الاستخلاص والتوسعة بالكامل إلى حزمة `hkdf 0.13`.
#[derive(ZeroizeOnDrop)]
pub(crate) struct Prk(Zeroizing<[u8; 32]>);

impl Prk {
    /// ينفّذ مرحلة `HKDF-Extract` (`PRK = HMAC-SHA256(salt, ikm_chunks...)`)
    /// عبر [`HkdfExtract<Sha256>`] بتدفّق مباشر لشرائح `IKM` دون مخزن وسيط أو تخصيص على الكومة.
    pub(crate) fn extract(salt: &[u8], ikm_chunks: &[&[u8]]) -> Result<Self, HkdfError> {
        let mut extractor = HkdfExtract::<Sha256>::new(Some(salt));
        for chunk in ikm_chunks {
            extractor.input_ikm(chunk);
        }
        let (prk_bytes, _hkdf) = extractor.finalize();
        let prk_bytes = Zeroizing::new(prk_bytes);
        let mut prk = Zeroizing::new([0u8; 32]);
        prk.copy_from_slice(prk_bytes.as_slice());
        Ok(Self(prk))
    }

    /// ينفّذ مرحلة `HKDF-Expand` لكتلة واحدة (`T(1)` بطول 32 بايت وفق RFC 5869):
    /// `OKM = HMAC-SHA256(PRK, info_chunks... || 0x01)` ويكتب الناتج مباشرةً في `out`.
    pub(crate) fn expand_into(
        &self,
        info_chunks: &[&[u8]],
        out: &mut [u8; 32],
    ) -> Result<(), HkdfError> {
        let hkdf = Hkdf::<Sha256>::from_prk(&*self.0).map_err(|_| HkdfError)?;
        hkdf.expand_multi_info(info_chunks, out)
            .map_err(|_| HkdfError)
    }

    /// ينفّذ `HKDF-Expand` لكتلة واحدة ويقتطع أول `N` بايت (`N <= 32`) مباشرةً إلى `out`.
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
        let hkdf = Hkdf::<Sha256>::from_prk(&*self.0).map_err(|_| HkdfError)?;
        hkdf.expand_multi_info(info_chunks, out)
            .map_err(|_| HkdfError)
    }
}

#[cfg(test)]
#[path = "hkdf_tests.rs"]
mod tests;
