//! التشفير المصادَق المتوافق سلكيًا مع مواصفة `PASETO v4.local`.

use super::{
    DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    PASETO_BODY_STACK_SCRATCH_BYTES, PASETO_FOOTER_STACK_SCRATCH_BYTES, PasetoScratchBuf,
    PasetoTokenLengths, compute_paseto_token_lengths, parse_paseto_v4_token,
};
use crate::encoding::{base64url_decode_into, base64url_encode_into};
use crate::hmac::pae_update;
use crate::{
    CtDigest32, PasetoLocalInboundNonce, PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError,
    SecretBuffer, SecretStr, SecretString,
};
use blake2::{
    Blake2bMac,
    digest::{
        FixedOutput, KeyInit, Mac,
        consts::{U32, U56},
    },
};
use chacha20::{
    XChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use stack_buf_primitives::StackScratch;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

type Blake2bMac256 = Blake2bMac<U32>;
type Blake2bMac448 = Blake2bMac<U56>;

/// ترويسة الرمز المحلي وفق مواصفة `PASETO v4.local`.
pub const PASETO_V4_LOCAL_HEADER: &str = "v4.local.";

/// طول قيمة `nonce` العشوائية في `PASETO v4.local` (32 بايت = 256-bit).
pub const PASETO_V4_LOCAL_NONCE_LEN: usize = 32;

/// السقف الأقصى الافتراضي لطول رمز `PASETO v4.local` كاملًا قبل التقسيم (`v4.local.<body>` أو `v4.local.<body>.<footer>`).
pub const DEFAULT_MAX_PASETO_TOKEN_BYTES: usize = PASETO_V4_LOCAL_HEADER.len()
    + DEFAULT_MAX_PASETO_BODY_BYTES
    + 1
    + DEFAULT_MAX_PASETO_FOOTER_BYTES;

/// طول وسم المصادقة `BLAKE2b-256` في `PASETO v4.local` (32 بايت = 256-bit).
const PASETO_V4_LOCAL_TAG_LEN: usize = 32;

/// سياق فصل النطاق الرسمي لاشتقاق مفتاح التشفير `Ek` (32 بايت) و `n2` (24 بايت) في `v4.local`.
const PASETO_V4_LOCAL_ENC_DOMAIN: &[u8] = b"paseto-encryption-key";

/// سياق فصل النطاق الرسمي لاشتقاق مفتاح المصادقة `Ak` (32 بايت) في `v4.local`.
const PASETO_V4_LOCAL_AUTH_DOMAIN: &[u8] = b"paseto-auth-key-for-aead";

type PasetoV4LocalSubkeys = (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 24]>,
    Zeroizing<[u8; 32]>,
);

fn compute_paseto_seal_lengths(
    plaintext_len: usize,
    footer_len: usize,
) -> Result<PasetoTokenLengths, PrimitiveError> {
    let body_len = PASETO_V4_LOCAL_NONCE_LEN
        .checked_add(plaintext_len)
        .and_then(|n| n.checked_add(PASETO_V4_LOCAL_TAG_LEN))
        .ok_or(PrimitiveError::TokenTooLarge {
            actual: usize::MAX,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        })?;
    compute_paseto_token_lengths(
        PASETO_V4_LOCAL_HEADER.len(),
        body_len,
        footer_len,
        PrimitiveError::PasetoEncryptionFailed,
    )
}

fn with_verified_paseto_v4_local<T>(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
    on_verified: impl FnOnce(&[u8], &[u8], &[u8; 32], &[u8; 24]) -> Result<T, PrimitiveError>,
) -> Result<T, PrimitiveError> {
    let parsed = parse_paseto_v4_token(
        token,
        PASETO_V4_LOCAL_HEADER,
        DEFAULT_MAX_PASETO_TOKEN_BYTES,
        PASETO_V4_LOCAL_NONCE_LEN + PASETO_V4_LOCAL_TAG_LEN,
    )?;

    let mut footer_stack = StackScratch::<PASETO_FOOTER_STACK_SCRATCH_BYTES>::new();
    let mut footer_scratch = if parsed.footer_b64.is_some() {
        Some(PasetoScratchBuf::alloc(
            &mut footer_stack,
            parsed.footer_decoded_len,
            PrimitiveError::InvalidBase64Url,
        )?)
    } else {
        None
    };
    let footer_slice: &[u8] = match (parsed.footer_b64, footer_scratch.as_mut()) {
        (Some(encoded), Some(scratch)) => base64url_decode_into(encoded, scratch.as_mut_slice())?,
        _ => &[],
    };

    let mut body_stack = StackScratch::<PASETO_BODY_STACK_SCRATCH_BYTES>::new();
    let mut body_scratch = PasetoScratchBuf::alloc(
        &mut body_stack,
        parsed.body_decoded_len,
        PrimitiveError::InvalidBase64Url,
    )?;
    let body = base64url_decode_into(parsed.body_b64, body_scratch.as_mut_slice())?;
    if body.len() < PASETO_V4_LOCAL_NONCE_LEN + PASETO_V4_LOCAL_TAG_LEN {
        return Err(PrimitiveError::PasetoPayloadTooShort);
    }

    let (nonce_bytes, rest) = body
        .split_at_checked(PASETO_V4_LOCAL_NONCE_LEN)
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;
    let inbound_nonce = PasetoLocalInboundNonce::try_from_slice(nonce_bytes)
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;
    let ct_len = rest
        .len()
        .checked_sub(PASETO_V4_LOCAL_TAG_LEN)
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;
    let (ciphertext, tag) = rest
        .split_at_checked(ct_len)
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;

    let (enc_key, xnonce_bytes, auth_key) = derive_paseto_v4_local_keys(
        key,
        inbound_nonce.as_bytes(),
        PrimitiveError::PasetoDecryptionFailed,
    )?;
    let expected_tag = compute_paseto_v4_local_tag(
        &auth_key,
        inbound_nonce.as_bytes(),
        ciphertext,
        footer_slice,
        implicit_assertion,
        PrimitiveError::PasetoDecryptionFailed,
    )?;

    // التحقق ثابت الزمن من الوسم قبل فك التشفير وقبل أي كتابة في مخازن المخرجات (Encrypt-then-MAC)
    if !bool::from(expected_tag.as_slice().ct_eq(tag)) {
        return Err(PrimitiveError::PasetoDecryptionFailed);
    }

    on_verified(ciphertext, footer_slice, &enc_key, &xnonce_bytes)
}

fn derive_paseto_v4_local_keys(
    key: &PasetoLocalKey,
    nonce: &[u8; PASETO_V4_LOCAL_NONCE_LEN],
    on_err: PrimitiveError,
) -> Result<PasetoV4LocalSubkeys, PrimitiveError> {
    let mut enc_kdf = Blake2bMac448::new_from_slice(key.as_bytes()).map_err(|_| on_err)?;
    enc_kdf.update(PASETO_V4_LOCAL_ENC_DOMAIN);
    enc_kdf.update(nonce);
    let mut tmp = Zeroizing::new([0u8; 56]);
    FixedOutput::finalize_into(enc_kdf, (&mut *tmp).into());

    let (enc_src, xnonce_src) = tmp.split_at_checked(32).ok_or(on_err)?;
    let mut enc_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(enc_src);

    let mut xnonce = Zeroizing::new([0u8; 24]);
    xnonce.copy_from_slice(xnonce_src);

    let mut auth_kdf =
        Blake2bMac256::new_from_slice(key.as_secret_bytes().as_slice()).map_err(|_| on_err)?;
    auth_kdf.update(PASETO_V4_LOCAL_AUTH_DOMAIN);
    auth_kdf.update(nonce);
    let mut auth_key = Zeroizing::new([0u8; 32]);
    FixedOutput::finalize_into(auth_kdf, (&mut *auth_key).into());

    Ok((enc_key, xnonce, auth_key))
}

fn compute_paseto_v4_local_tag(
    auth_key: &[u8; 32],
    nonce: &[u8; PASETO_V4_LOCAL_NONCE_LEN],
    ciphertext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
    on_err: PrimitiveError,
) -> Result<CtDigest32, PrimitiveError> {
    let mut mac = Blake2bMac256::new_from_slice(auth_key).map_err(|_| on_err)?;
    pae_update(
        &mut mac,
        &[
            PASETO_V4_LOCAL_HEADER.as_bytes(),
            nonce,
            ciphertext,
            footer,
            implicit_assertion,
        ],
    );
    Ok(CtDigest32::from_writer(|out| {
        FixedOutput::finalize_into(mac, out.into());
    }))
}

/// يشفّر حمولة في رمز `PASETO v4.local` مباشرةً داخل مخزن مخرجات المستدعي (`out`) بصفر تخصيصات كومة
/// لرموز الجلسات القياسية (حتى 2 KiB للجسم المفكوك)، مع استهلاك [`PasetoLocalOutboundNonce`] بالملكية (`move`).
pub fn seal_paseto_v4_local_into<'a>(
    key: &PasetoLocalKey,
    nonce: PasetoLocalOutboundNonce,
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
    out: &'a mut [u8],
) -> Result<SecretStr<'a>, PrimitiveError> {
    let lengths = compute_paseto_seal_lengths(plaintext.len(), footer.len())?;
    let actual_len = out.len();
    let dst = out
        .get_mut(..lengths.total_len)
        .ok_or(PrimitiveError::OutputBufferTooSmall {
            required: lengths.total_len,
            actual: actual_len,
        })?;
    nonce.consume_with(|nonce_bytes| {
        let (enc_key, xnonce_bytes, auth_key) =
            derive_paseto_v4_local_keys(key, nonce_bytes, PrimitiveError::PasetoEncryptionFailed)?;

        let mut body_stack = StackScratch::<PASETO_BODY_STACK_SCRATCH_BYTES>::new();
        let mut body_scratch = PasetoScratchBuf::alloc(
            &mut body_stack,
            lengths.body_len,
            PrimitiveError::PasetoEncryptionFailed,
        )?;
        let body = body_scratch.as_mut_slice();
        let (body_nonce, body_rest) = body
            .split_at_mut_checked(PASETO_V4_LOCAL_NONCE_LEN)
            .ok_or(PrimitiveError::PasetoEncryptionFailed)?;
        let (body_ct, body_tag) = body_rest
            .split_at_mut_checked(plaintext.len())
            .ok_or(PrimitiveError::PasetoEncryptionFailed)?;
        body_nonce.copy_from_slice(nonce_bytes);
        body_ct.copy_from_slice(plaintext);

        let mut cipher = XChaCha20::new(enc_key.as_ref().into(), xnonce_bytes.as_ref().into());
        cipher
            .try_apply_keystream(body_ct)
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;

        let tag = compute_paseto_v4_local_tag(
            &auth_key,
            nonce_bytes,
            body_ct,
            footer,
            implicit_assertion,
            PrimitiveError::PasetoEncryptionFailed,
        )?;
        body_tag.copy_from_slice(tag.as_slice());

        let header_len = PASETO_V4_LOCAL_HEADER.len();
        let (dst_header, dst_after_header) = dst
            .split_at_mut_checked(header_len)
            .ok_or(PrimitiveError::PasetoEncryptionFailed)?;
        dst_header.copy_from_slice(PASETO_V4_LOCAL_HEADER.as_bytes());
        let (dst_body, dst_footer_part) = dst_after_header
            .split_at_mut_checked(lengths.body_b64_len)
            .ok_or(PrimitiveError::PasetoEncryptionFailed)?;
        base64url_encode_into(body, dst_body)
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        if !footer.is_empty() {
            let (dot, dst_footer) = dst_footer_part
                .split_first_mut()
                .ok_or(PrimitiveError::PasetoEncryptionFailed)?;
            *dot = b'.';
            base64url_encode_into(footer, dst_footer)
                .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        }
        Ok(())
    })?;
    std::str::from_utf8(dst)
        .map(SecretStr::new)
        .map_err(|_| PrimitiveError::PasetoEncryptionFailed)
}

/// يشفّر حمولة في رمز محلي متوافق سلكيًا مع مواصفة `PASETO v4.local`:
/// اشتقاق `BLAKE2b` المفتاحي (`Ek`, `n2`, `Ak`) + تشفير `XChaCha20` + وسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
///
/// يصادق هذا البناء على الترويسة (`v4.local.`)، وقيمة `nonce` (32 بايت)، والنص المشفّر،
/// والتذييل الاختياري (`footer`)، والادعاء الضمني (`implicit_assertion`) معًا دون السماح بأي عبث.
///
/// **قاعدة أمنية:** تستهلك هذه الدالة [`PasetoLocalOutboundNonce`] بالملكية (`move`) لمنع إعادة
/// استخدام قيمة `nonce` نفسها مرتين تحت نفس المفتاح وقت الترجمة؛ وتتيح `from_bytes` تحت ميزة
/// `test-vectors` اختبارات حتمية لمتجهات المواصفة دون كشفها في بناء الإنتاج الافتراضي.
///
/// ```compile_fail,E0382
/// use token_primitives::{PasetoLocalKey, PasetoLocalOutboundNonce, seal_paseto_v4_local};
///
/// let key = PasetoLocalKey::new([0x77u8; 32]);
/// let nonce = PasetoLocalOutboundNonce::generate().unwrap();
/// let _t1 = seal_paseto_v4_local(&key, nonce, b"msg-1", b"", b"").unwrap();
/// // ❌ خطأ ترجمة E0382: تم استهلاك قيمة `nonce` بالنقل ولا يمكن إعادة استخدامه
/// let _t2 = seal_paseto_v4_local(&key, nonce, b"msg-2", b"", b"").unwrap();
/// ```
pub fn seal_paseto_v4_local(
    key: &PasetoLocalKey,
    nonce: PasetoLocalOutboundNonce,
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<SecretString, PrimitiveError> {
    let lengths = compute_paseto_seal_lengths(plaintext.len(), footer.len())?;
    let mut out = Zeroizing::new(vec![0u8; lengths.total_len]);
    let _ = seal_paseto_v4_local_into(key, nonce, plaintext, footer, implicit_assertion, &mut out)?;
    String::from_utf8(std::mem::take(&mut *out))
        .map(SecretString::new)
        .map_err(|err| {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            PrimitiveError::PasetoEncryptionFailed
        })
}

/// يفك تشفير رمز `PASETO v4.local` مباشرةً في مخزني المستدعي (`plaintext_out` و `footer_out`)
/// بصفر تخصيصات كومة لرموز الجلسات القياسية، مع الالتزام الصارم بـ `Encrypt-then-MAC` (لا يُكتب أي بايت
/// في مخازن المخرجات قبل نجاح التحقق ثابت الزمن من وسم `BLAKE2b-256`).
pub fn open_paseto_v4_local_into<'a>(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
    plaintext_out: &'a mut [u8],
    footer_out: &'a mut [u8],
) -> Result<(&'a [u8], &'a [u8]), PrimitiveError> {
    let (pt_len, footer_len) = with_verified_paseto_v4_local(
        key,
        token,
        implicit_assertion,
        |ciphertext, footer_slice, enc_key, xnonce_bytes| {
            let pt_cap = plaintext_out.len();
            let pt_dst = plaintext_out.get_mut(..ciphertext.len()).ok_or(
                PrimitiveError::OutputBufferTooSmall {
                    required: ciphertext.len(),
                    actual: pt_cap,
                },
            )?;
            let footer_cap = footer_out.len();
            let footer_dst = footer_out.get_mut(..footer_slice.len()).ok_or(
                PrimitiveError::OutputBufferTooSmall {
                    required: footer_slice.len(),
                    actual: footer_cap,
                },
            )?;

            pt_dst.copy_from_slice(ciphertext);
            let mut cipher = XChaCha20::new(enc_key.into(), xnonce_bytes.into());
            if cipher.try_apply_keystream(pt_dst).is_err() {
                pt_dst.zeroize();
                return Err(PrimitiveError::PasetoDecryptionFailed);
            }
            footer_dst.copy_from_slice(footer_slice);
            Ok((ciphertext.len(), footer_slice.len()))
        },
    )?;

    let pt = plaintext_out
        .get(..pt_len)
        .ok_or(PrimitiveError::PasetoDecryptionFailed)?;
    let ft = footer_out
        .get(..footer_len)
        .ok_or(PrimitiveError::PasetoDecryptionFailed)?;
    Ok((pt, ft))
}

/// يفك تشفير رمز `PASETO v4.local` بعد التحقق ثابت الزمن من وسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
///
/// تعيد الدالة النص الصريح داخل [`SecretBuffer`] (`ZeroizeOnDrop` مع حجب `Debug` ومنع `==`
/// قصيرة الدائرة) إلى جانب التذييل غير المشفّر (`Vec<u8>`).
pub fn open_paseto_v4_local(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
) -> Result<(SecretBuffer, Vec<u8>), PrimitiveError> {
    with_verified_paseto_v4_local(
        key,
        token,
        implicit_assertion,
        |ciphertext, footer_slice, enc_key, xnonce_bytes| {
            let mut plaintext = Zeroizing::new(ciphertext.to_vec());
            let mut cipher = XChaCha20::new(enc_key.into(), xnonce_bytes.into());
            cipher
                .try_apply_keystream(&mut plaintext)
                .map_err(|_| PrimitiveError::PasetoDecryptionFailed)?;

            let footer = if footer_slice.is_empty() {
                Vec::new()
            } else {
                footer_slice.to_vec()
            };

            Ok((SecretBuffer::new(std::mem::take(&mut *plaintext)), footer))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_mac_zeroize_on_drop_components() {
        use blake2::digest::CtOutput;
        use rl_test_utils::assert_zeroize_on_drop;

        assert_zeroize_on_drop::<Blake2bMac256>();
        assert_zeroize_on_drop::<Blake2bMac448>();
        assert_zeroize_on_drop::<CtOutput<Blake2bMac256>>();
        assert_zeroize_on_drop::<CtOutput<Blake2bMac448>>();
    }

    #[test]
    fn seal_paseto_v4_local_enforces_body_and_footer_caps() {
        let key = PasetoLocalKey::new([0x33u8; 32]);

        let max_plaintext = vec![0xAAu8; (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3 - 64];
        let max_footer = vec![0xBBu8; (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3];
        let nonce_ok = PasetoLocalOutboundNonce::generate().unwrap();
        let sealed = seal_paseto_v4_local(&key, nonce_ok, &max_plaintext, &max_footer, b"ctx")
            .expect("exact boundary plaintext and footer must succeed");
        let (opened, opened_footer) = open_paseto_v4_local(&key, sealed.as_str(), b"ctx").unwrap();
        assert_eq!(opened.as_slice(), max_plaintext.as_slice());
        assert_eq!(opened_footer, max_footer);

        let oversized_plaintext = vec![0xAAu8; (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3 - 63];
        let nonce_big_body = PasetoLocalOutboundNonce::generate().unwrap();
        assert!(matches!(
            seal_paseto_v4_local(&key, nonce_big_body, &oversized_plaintext, b"", b""),
            Err(PrimitiveError::TokenTooLarge {
                max: DEFAULT_MAX_PASETO_BODY_BYTES,
                ..
            })
        ));

        let oversized_footer = vec![0xBBu8; (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3 + 1];
        let nonce_big_footer = PasetoLocalOutboundNonce::generate().unwrap();
        assert!(matches!(
            seal_paseto_v4_local(&key, nonce_big_footer, b"ok", &oversized_footer, b""),
            Err(PrimitiveError::TokenTooLarge {
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
                ..
            })
        ));
    }
}
