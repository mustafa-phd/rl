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
mod tests {
    use super::*;
    use crate::aead::constant_time_eq;

    #[test]
    fn prk_implements_zeroize_on_drop_and_matches_rfc5869_test_case_1() {
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<Prk>();

        // RFC 5869 Appendix A.1 (Test Case 1): first 32 bytes of OKM (T(1)).
        let ikm = [0x0bu8; 22];
        let salt = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let info = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
        let expected_okm: [u8; 32] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf,
        ];

        let prk = Prk::extract(&salt, &[&ikm[..10], &ikm[10..]]).unwrap();
        let mut okm = Zeroizing::new([0u8; 32]);
        prk.expand_into(&[&info[..4], &info[4..]], &mut okm)
            .unwrap();
        assert!(constant_time_eq(okm.as_slice(), &expected_okm));

        let mut trunc = Zeroizing::new([0u8; 12]);
        prk.expand_truncated_into(&[&info[..]], &mut trunc).unwrap();
        assert!(constant_time_eq(trunc.as_slice(), &expected_okm[..12]));
    }
}
