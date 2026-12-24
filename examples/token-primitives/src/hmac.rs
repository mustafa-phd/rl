//! بدائيات `HMAC-SHA256` المتدفقة وترميز ما قبل المصادقة `PAE` ومساعدات التوقيت الثابت.

use crate::{CtDigest32, HmacKey, PrimitiveError, SecretKeyBytes, constant_time_eq};
use blake2::digest::Mac;
use subtle::ConstantTimeEq;

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت داخل [`CtDigest32`] على مدخل التوقيع `signing_input`
/// باستخدام مفتاح مصرَّح له عبر السمة المختومة [`HmacKey`].
pub fn compute_hs256_mac(key: &impl HmacKey, signing_input: &[u8]) -> CtDigest32 {
    let mut mac = secret_primitives::hmac_framing::init_hmac_sha256(key.hmac_key_bytes());
    mac.update(signing_input);
    secret_primitives::hmac_framing::finalize_hmac_digest(mac)
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق شرائح مسبوقة بالطول (`u64` بترتيب `Big-Endian`)
/// دون أي تخصيص وسيط لـ `Vec<u8>`، مما يمنع غموض اللصق بين الحقول (`["ab", "c"] != ["a", "bc"]`).
pub fn compute_hs256_mac_length_prefixed(key: &impl HmacKey, parts: &[&[u8]]) -> CtDigest32 {
    secret_primitives::hmac_framing::compute_hs256_mac_length_prefixed(key.hmac_key_bytes(), parts)
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق بادئة ثابتة الطول (`fixed_prefix` مثل طابع
/// زمني `Big-Endian`) متبوعةً بشرائح مسبوقة بالطول (`u64` بترتيب `Big-Endian`) دون أي تخصيص كومة.
pub fn compute_hs256_mac_framed(
    key: &impl HmacKey,
    fixed_prefix: &[u8],
    parts: &[&[u8]],
) -> CtDigest32 {
    secret_primitives::hmac_framing::compute_hs256_mac_framed(
        key.hmac_key_bytes(),
        fixed_prefix,
        parts,
    )
}

/// يغذّي حالة تجزئة أو MAC مباشرةً بترميز ما قبل المصادقة القياسي (`PAE`) دون أي تخصيص كومة.
pub fn pae_update<U: blake2::digest::Update>(state: &mut U, pieces: &[&[u8]]) {
    state.update(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        state.update(&(piece.len() as u64).to_le_bytes());
        state.update(piece);
    }
}

/// يحسب وسم `HMAC-SHA256` بطول 32 بايت بالتدفق المباشر فوق ترميز `PAE` القياسي دون أي تخصيص كومة.
pub fn compute_hs256_mac_pae(key: &impl HmacKey, pieces: &[&[u8]]) -> CtDigest32 {
    let mut mac = secret_primitives::hmac_framing::init_hmac_sha256(key.hmac_key_bytes());
    pae_update(&mut mac, pieces);
    secret_primitives::hmac_framing::finalize_hmac_digest(mac)
}

fn pae_encoded_len(
    piece_lens: impl IntoIterator<Item = usize>,
    piece_count: usize,
) -> Option<usize> {
    let header_len = piece_count.checked_mul(8)?.checked_add(8)?;
    piece_lens
        .into_iter()
        .try_fold(header_len, |acc, len| acc.checked_add(len))
}

/// ترميز ما قبل المصادقة القياسي (`PAE` — Pre-Authentication Encoding) وفق مواصفة PASETO.
///
/// يكتب عدد القطع كـ `u64` بترتيب `Little-Endian`، ثم لكل قطعة يكتب طولها كـ `u64` (`LE`)
/// متبوعًا ببايتات القطعة؛ مما يمنع غموض اللصق (`PAE(["ab", "c"]) != PAE(["a", "bc"])`).
/// يعيد `Err(PrimitiveError::PaeLengthOverflow)` عند فيضان حساب الطول الكلي (حماية على معماريات 32-bit).
pub fn pae_encode(pieces: &[&[u8]]) -> Result<Vec<u8>, PrimitiveError> {
    let total_len = pae_encoded_len(pieces.iter().map(|p| p.len()), pieces.len())
        .ok_or(PrimitiveError::PaeLengthOverflow)?;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        out.extend_from_slice(&(piece.len() as u64).to_le_bytes());
        out.extend_from_slice(piece);
    }
    Ok(out)
}

/// عمل وهمي ثابت الزمن محمي بـ `std::hint::black_box` للحسابات غير الموجودة
/// لمنع المحسّن (`LLVM`) من حذف حشو التوقيت في بناء `--release` وتقليص كاشف تعداد المستخدمين.
///
/// يعيد دائمًا `false` بعد تنفيذ `HMAC-SHA256` ومقارنة ثابتة الزمن.
pub fn constant_time_dummy_work(input: &[u8]) -> bool {
    let dummy_key = std::hint::black_box(SecretKeyBytes::new(*b"dummy-user-enum-timing-pad-32b!!"));
    let digest = compute_hs256_mac(&dummy_key, std::hint::black_box(input));
    let _ = std::hint::black_box(constant_time_eq(digest.as_slice(), dummy_key.as_slice()));
    false
}

/// مقارنة وهمية ثابتة الزمن لبصمة بطول 32 بايت ([`CtDigest32`]) محمية بـ `std::hint::black_box`
/// لإخفاء غياب السجل في جداول البحث ومنع المحسّن من حذف المقارنة في بناء `--release`.
///
/// يعيد دائمًا `false` حتى لو كانت البصمة المرشَّحة صفريّة بالكامل.
pub fn constant_time_dummy_digest_eq(candidate: &CtDigest32) -> bool {
    let dummy_digest = std::hint::black_box(CtDigest32::new([0u8; 32]));
    let _ = std::hint::black_box(std::hint::black_box(candidate).ct_eq(&dummy_digest));
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pae_encoded_len_detects_overflow() {
        assert_eq!(pae_encoded_len([], 0), Some(8));
        assert_eq!(pae_encoded_len([2, 1], 2), Some(8 + 16 + 3));
        // فيضان في piece_count * 8
        assert_eq!(pae_encoded_len([], usize::MAX / 8 + 1), None);
        // فيضان في جمع أطوال القطع مع الترويسات
        assert_eq!(pae_encoded_len([usize::MAX - 15], 1), None);
        assert_eq!(pae_encoded_len([usize::MAX / 2, usize::MAX / 2], 2), None);
    }

    #[test]
    fn hmac_and_sha256_zeroize_on_drop_components() {
        use hmac::digest::{
            CtOutput,
            block_api::{Buffer, CoreProxy},
        };
        use rl_test_utils::assert_zeroize_on_drop;
        use secret_primitives::hmac_framing::HmacSha256;
        use sha2::Sha256;

        // `sha2/zeroize` enables `ZeroizeOnDrop` on `Sha256` (and its inner `Sha256VarCore`
        // used by `Hmac<Sha256>` for `digest` and `opad_digest`).
        assert_zeroize_on_drop::<Sha256>();
        // `hmac 0.13` does not implement the `ZeroizeOnDrop` marker directly on `Hmac<D>`,
        // but `hmac/zeroize` forwards `digest/zeroize` and `block-buffer/zeroize`, ensuring
        // both `HmacSha256`'s internal block buffer and `CtOutput<HmacSha256>` zeroize on drop.
        assert_zeroize_on_drop::<CtOutput<HmacSha256>>();
        assert_zeroize_on_drop::<Buffer<<HmacSha256 as CoreProxy>::Core>>();
    }
}
