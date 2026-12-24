//! بدائيات تأطير `HMAC-SHA256` المسبوق بالطول (`Big-Endian u64`) المشتركة عبر مساحة العمل
//! (مفعَّلة اختياريًا خلف ميزة `hmac-framing` لتفادي تحميل `hmac`/`sha2` في الحزم التي لا تحتاجها).
//!
//! توفّر هذه الوحدة مصدر الحقيقة الوحيد لتهيئة `HMAC-SHA256` وفق RFC 2104 (مع تصفير كتلة المفتاح
//! بحجم 64 بايت على المكدس)، وإنهاء البصمة مباشرةً داخل [`CtDigest32`]، وحساب وسوم `HMAC-SHA256`
//! المتدفّقة دون تخصيص كومة فوق شرائح مسبوقة بالطول أو ببادئة ثابتة الطول.

use hmac::Mac as _;
use hmac::digest::{FixedOutput, KeyInit as _};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::CtDigest32;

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
    } else {
        key_block[..key.len()].copy_from_slice(key);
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
