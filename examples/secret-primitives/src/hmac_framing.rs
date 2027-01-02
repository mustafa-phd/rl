//! بدائيات تأطير `HMAC-SHA256` المسبوق بالطول (`Big-Endian u64`) المشتركة عبر مساحة العمل
//! (مفعَّلة اختياريًا خلف ميزة `hmac-framing` لتفادي تحميل `hmac`/`sha2` في الحزم التي لا تحتاجها).
//!
//! توفّر هذه الوحدة مصدر الحقيقة الوحيد لتهيئة `HMAC-SHA256` وفق RFC 2104 (مع تصفير كتلة المفتاح
//! بحجم 64 بايت على المكدس)، وإنهاء البصمة مباشرةً داخل [`CtDigest32`]، وحساب وسوم `HMAC-SHA256`
//! المتدفّقة دون تخصيص كومة فوق شرائح مسبوقة بالطول أو ببادئة ثابتة الطول.

use core::fmt;

use hmac::Mac as _;
use hmac::digest::{FixedOutput, KeyInit as _};
use sha2::{Digest as _, Sha256};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::{CtDigest32, SecretKeyBytes, constant_time_eq};

/// نوع `HMAC-SHA256` المشترك عبر حزم مساحة العمل.
pub type HmacSha256 = hmac::Hmac<Sha256>;

/// مهيّئ `HMAC-SHA256` غير قابل للانهيار وفق RFC 2104 مع تصفير كتلة المفتاح (64 بايت) على المكدس.
#[inline]
pub fn init_hmac_sha256(key: &[u8]) -> HmacSha256 {
    let mut key_block = Zeroizing::new([0u8; 64]);
    if key.len() > key_block.len() {
        let mut hasher = Sha256::new();
        hasher.update(key);
        if let Some((digest_slot, _)) = key_block.split_first_chunk_mut::<32>() {
            FixedOutput::finalize_into(hasher, digest_slot.into());
        }
    } else if let Some(dst) = key_block.get_mut(..key.len()) {
        dst.copy_from_slice(key);
    }
    HmacSha256::new((&*key_block).into())
}

/// يُنهي حالة [`HmacSha256`] مباشرةً داخل [`CtDigest32`] دون نسخة وسطية غير مصفَّرة على المكدس.
#[inline]
pub fn finalize_hmac_digest(mac: HmacSha256) -> CtDigest32 {
    CtDigest32::from_writer(|out| {
        FixedOutput::finalize_into(mac, out.into());
    })
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق شرائح مسبوقة بالطول (`u64` بترتيب `Big-Endian`)
/// دون أي تخصيص وسيط على الكومة، مما يمنع غموض اللصق بين الحقول (`["ab", "c"] != ["a", "bc"]`).
pub fn compute_hs256_mac_length_prefixed(key: &[u8], parts: &[&[u8]]) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    finalize_hmac_digest(mac)
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق بادئة ثابتة الطول (`fixed_prefix`)
/// متبوعةً بشرائح مسبوقة بالطول (`u64` بترتيب `Big-Endian`) دون أي تخصيص على الكومة.
pub fn compute_hs256_mac_framed(key: &[u8], fixed_prefix: &[u8], parts: &[&[u8]]) -> CtDigest32 {
    let mut mac = init_hmac_sha256(key);
    mac.update(fixed_prefix);
    for part in parts {
        mac.update(&(part.len() as u64).to_be_bytes());
        mac.update(part);
    }
    finalize_hmac_digest(mac)
}

/// نواة مدقّق `HMAC-SHA256` مفصولة النطاق (32 بايت للمفتاح و32 بايت للوسم [`CtDigest32`])
/// تجمع التصفير المتطاير التلقائي (`ZeroizeOnDrop` عبر [`SecretKeyBytes<32>`])، وحجب `Debug`،
/// والتأطير المسبوق بالطول لمنع التداخل بين النطاقات والحقول، والمقارنة ثابتة الزمن عبر
/// [`constant_time_eq`]؛ مع حجب `Clone`/`Copy`/`PartialEq`/`Eq` وقت الترجمة.
///
/// ```compile_fail,E0369
/// use secret_primitives::hmac_framing::DomainHmacVerifier;
///
/// let a = DomainHmacVerifier::new(b"tx-v1", "TxVerifier", [0x11u8; 32]);
/// let b = DomainHmacVerifier::new(b"tx-v1", "TxVerifier", [0x11u8; 32]);
/// // ❌ خطأ ترجمة E0369: لا يُشتق `PartialEq` لمنع المقارنة غير ثابتة الزمن للمفتاح السري
/// let _ = a == b;
/// ```
#[derive(ZeroizeOnDrop)]
pub struct DomainHmacVerifier {
    key: SecretKeyBytes<32>,
    #[zeroize(skip)]
    domain: &'static [u8],
    #[zeroize(skip)]
    debug_name: &'static str,
}

impl fmt::Debug for DomainHmacVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}([REDACTED])", self.debug_name)
    }
}

impl DomainHmacVerifier {
    /// يُنشئ نواة مدقّق `HMAC-SHA256` مرتبطةً ببادئة نطاق ثابتة `domain` ومفتاح سري بطول 32 بايت.
    pub const fn new(domain: &'static [u8], debug_name: &'static str, key: [u8; 32]) -> Self {
        Self {
            key: SecretKeyBytes::new(key),
            domain,
            debug_name,
        }
    }

    /// يحسب وسم `HMAC-SHA256` بطول 32 بايت فوق بادئة النطاق المسبوقة بالطول ثم الحقول القانونية
    /// المسبوقة بالطول (`u64` بترتيب `Big-Endian`) دون أي تخصيص على الكومة.
    pub fn compute_tag(&self, fields: &[&[u8]]) -> CtDigest32 {
        let mut mac = init_hmac_sha256(self.key.as_slice());
        mac.update(&(self.domain.len() as u64).to_be_bytes());
        mac.update(self.domain);
        for field in fields {
            mac.update(&(field.len() as u64).to_be_bytes());
            mac.update(field);
        }
        finalize_hmac_digest(mac)
    }

    /// يتحقق بزمن ثابت من صحة وسم `HMAC-SHA256` بطول 32 بايت للنطاق والحقول المحددة.
    pub fn verify_tag(&self, fields: &[&[u8]], tag: &[u8]) -> bool {
        if tag.len() != 32 {
            return false;
        }
        let expected = self.compute_tag(fields);
        constant_time_eq(expected.as_slice(), tag)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rl_test_utils::assert_zeroize_on_drop;

    #[test]
    fn init_hmac_sha256_matches_reference_across_rfc2104_key_lengths() {
        for key_len in [0usize, 1, 32, 63, 64, 65, 131] {
            let key: Vec<u8> = (0..key_len).map(|i| ((i * 37) & 0xFF) as u8).collect();
            let payload = b"rfc2104-parity-payload";

            let mut mac = init_hmac_sha256(&key);
            mac.update(payload);
            let actual = finalize_hmac_digest(mac);

            let mut reference = HmacSha256::new_from_slice(&key).unwrap();
            reference.update(payload);
            let expected: [u8; 32] = reference.finalize().into_bytes().into();

            assert_eq!(
                actual.as_bytes(),
                &expected,
                "HMAC-SHA256 mismatch for key length {key_len}"
            );
        }
    }

    #[test]
    fn length_prefixed_and_framed_prevent_concatenation_ambiguity_and_match_wire_format() {
        let key = [0x42u8; 32];

        assert_ne!(
            compute_hs256_mac_length_prefixed(&key, &[b"ab", b"c"]),
            compute_hs256_mac_length_prefixed(&key, &[b"a", b"bc"])
        );
        assert_ne!(
            compute_hs256_mac_length_prefixed(&key, &[]),
            compute_hs256_mac_length_prefixed(&key, &[b""])
        );

        let domain = b"test.domain";
        let mut prefix = Vec::with_capacity(8 + domain.len());
        prefix.extend_from_slice(&(domain.len() as u64).to_be_bytes());
        prefix.extend_from_slice(domain);

        let via_framed = compute_hs256_mac_framed(&key, &prefix, &[b"part-1", b"part-2"]);
        let via_lp = compute_hs256_mac_length_prefixed(&key, &[domain, b"part-1", b"part-2"]);
        assert_eq!(via_framed, via_lp);
    }

    #[test]
    fn domain_hmac_verifier_redacts_zeroizes_and_blocks_forgery_and_cross_domain_replay() {
        assert_zeroize_on_drop::<DomainHmacVerifier>();
        assert!(core::mem::needs_drop::<DomainHmacVerifier>());

        let key = [0xA5u8; 32];
        let tx_verifier = DomainHmacVerifier::new(b"tx-v1", "KeyedTxVerifier", key);
        let transfer_verifier =
            DomainHmacVerifier::new(b"transfer-v1", "KeyedTransferVerifier", key);

        assert_eq!(format!("{tx_verifier:?}"), "KeyedTxVerifier([REDACTED])");
        assert_eq!(format!("{tx_verifier:#?}"), "KeyedTxVerifier([REDACTED])");
        assert_eq!(
            format!("{transfer_verifier:?}"),
            "KeyedTransferVerifier([REDACTED])"
        );
        assert!(!format!("{tx_verifier:?}").contains("165"));
        assert!(!format!("{tx_verifier:?}").contains("a5"));
        assert!(!format!("{tx_verifier:?}").contains("A5"));

        let id = 7u64.to_be_bytes();
        let amount = 500u64.to_be_bytes();
        let tampered_amount = 501u64.to_be_bytes();
        let fields: [&[u8]; 2] = [&id, &amount];

        let tx_tag = tx_verifier.compute_tag(&fields);
        let expected_lp = compute_hs256_mac_length_prefixed(&key, &[b"tx-v1", &id, &amount]);
        assert_eq!(tx_tag, expected_lp);
        assert!(tx_verifier.verify_tag(&fields, tx_tag.as_slice()));

        // رفض التزوير بتبديل أي بت أو بتغيير الطول
        assert!(!tx_verifier.verify_tag(&fields, &tx_tag.as_slice()[..31]));
        let mut flipped = *tx_tag.as_bytes();
        flipped[0] ^= 0x01;
        assert!(!tx_verifier.verify_tag(&fields, &flipped));

        // رفض التلاعب بالمبلغ عبر XOR خطي أو إعادة الاستخدام عبر النطاقات
        assert!(!tx_verifier.verify_tag(&[&id, &tampered_amount], tx_tag.as_slice()));
        assert!(!transfer_verifier.verify_tag(&fields, tx_tag.as_slice()));
        assert_ne!(tx_tag, transfer_verifier.compute_tag(&fields));
    }
}
