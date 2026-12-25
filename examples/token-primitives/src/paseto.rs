//! التشفير المصادَق المتوافق سلكيًا مع مواصفة `PASETO v4.local`.

use crate::encoding::{
    base64url_decode_into, base64url_decoded_len_exact, base64url_encode_into,
    base64url_encoded_len,
};
use crate::hmac::pae_update;
use crate::{
    CtDigest32, PasetoLocalInboundNonce, PasetoLocalKey, PasetoLocalOutboundNonce, PrimitiveError,
    SecretBuffer, SecretString,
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

/// طول الـ `nonce` العشوائي في `PASETO v4.local` (32 بايت = 256-bit).
pub const PASETO_V4_LOCAL_NONCE_LEN: usize = 32;

/// السقف الأقصى الافتراضي لطول جسم `PASETO v4.local` المرمَّز بـ `Base64url` قبل فك الترميز (64 KiB).
pub const DEFAULT_MAX_PASETO_BODY_BYTES: usize = 64 * 1024;

/// السقف الأقصى الافتراضي لطول تذييل `PASETO v4.local` المرمَّز بـ `Base64url` قبل فك الترميز (4 KiB).
pub const DEFAULT_MAX_PASETO_FOOTER_BYTES: usize = 4 * 1024;

/// السقف الأقصى الافتراضي لطول رمز `PASETO v4.local` كاملًا قبل التقسيم (`v4.local.<body>` أو `v4.local.<body>.<footer>`).
pub const DEFAULT_MAX_PASETO_TOKEN_BYTES: usize = PASETO_V4_LOCAL_HEADER.len()
    + DEFAULT_MAX_PASETO_BODY_BYTES
    + 1
    + DEFAULT_MAX_PASETO_FOOTER_BYTES;

/// طول وسم المصادقة `BLAKE2b-256` في `PASETO v4.local` (32 بايت = 256-bit).
const PASETO_V4_LOCAL_TAG_LEN: usize = 32;

/// السقف الأقصى لطول جسم `PASETO v4.local` بعد فك `Base64url` (48 KiB = 49,152 بايت).
const MAX_DECODED_PASETO_BODY_BYTES: usize = (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3;

/// السقف الأقصى لطول تذييل `PASETO v4.local` بعد فك `Base64url` (3 KiB = 3,072 بايت).
const MAX_DECODED_PASETO_FOOTER_BYTES: usize = (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3;

/// سياق فصل النطاق الرسمي لاشتقاق مفتاح التشفير `Ek` (32 بايت) و `n2` (24 بايت) في `v4.local`.
const PASETO_V4_LOCAL_ENC_DOMAIN: &[u8] = b"paseto-encryption-key";

/// سياق فصل النطاق الرسمي لاشتقاق مفتاح المصادقة `Ak` (32 بايت) في `v4.local`.
const PASETO_V4_LOCAL_AUTH_DOMAIN: &[u8] = b"paseto-auth-key-for-aead";

type PasetoV4LocalSubkeys = (
    Zeroizing<[u8; 32]>,
    Zeroizing<[u8; 24]>,
    Zeroizing<[u8; 32]>,
);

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

    let mut enc_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&tmp[..32]);

    let mut xnonce = Zeroizing::new([0u8; 24]);
    xnonce.copy_from_slice(&tmp[32..56]);

    let mut auth_kdf = Blake2bMac256::new_from_slice(key.as_bytes()).map_err(|_| on_err)?;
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

/// يشفّر حمولة في رمز محلي متوافق سلكيًا مع مواصفة `PASETO v4.local`:
/// اشتقاق `BLAKE2b` المفتاحي (`Ek`, `n2`, `Ak`) + تشفير `XChaCha20` + وسم `BLAKE2b-256` فوق `PAE([h, n, c, f, i])`.
///
/// يصادق هذا البناء على الترويسة (`v4.local.`)، والـ `nonce` (32 بايت)، والنص المشفّر،
/// والتذييل الاختياري (`footer`)، والادعاء الضمني (`implicit_assertion`) معًا دون السماح بأي عبث.
///
/// **قاعدة أمنية:** تستهلك هذه الدالة [`PasetoLocalOutboundNonce`] بالملكية (`move`) لمنع إعادة
/// استخدام نفس الـ `nonce` مرتين تحت نفس المفتاح وقت الترجمة؛ وتتيح `from_bytes` تحت ميزة
/// `test-vectors` اختبارات حتمية لمتجهات المواصفة دون كشفها في بناء الإنتاج الافتراضي.
///
/// ```compile_fail,E0382
/// use token_primitives::{PasetoLocalKey, PasetoLocalOutboundNonce, seal_paseto_v4_local};
///
/// let key = PasetoLocalKey::new([0x77u8; 32]);
/// let nonce = PasetoLocalOutboundNonce::generate().unwrap();
/// let _t1 = seal_paseto_v4_local(&key, nonce, b"msg-1", b"", b"").unwrap();
/// // ❌ خطأ ترجمة E0382: تم استهلاك الـ nonce بالنقل ولا يمكن إعادة استخدامه
/// let _t2 = seal_paseto_v4_local(&key, nonce, b"msg-2", b"", b"").unwrap();
/// ```
pub fn seal_paseto_v4_local(
    key: &PasetoLocalKey,
    nonce: PasetoLocalOutboundNonce,
    plaintext: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<SecretString, PrimitiveError> {
    let body_len = PASETO_V4_LOCAL_NONCE_LEN
        .checked_add(plaintext.len())
        .and_then(|n| n.checked_add(PASETO_V4_LOCAL_TAG_LEN))
        .ok_or(PrimitiveError::TokenTooLarge {
            actual: usize::MAX,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        })?;
    if body_len > DEFAULT_MAX_PASETO_BODY_BYTES {
        return Err(PrimitiveError::TokenTooLarge {
            actual: body_len,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        });
    }
    let body_b64_len = base64url_encoded_len(body_len).ok_or(PrimitiveError::TokenTooLarge {
        actual: usize::MAX,
        max: DEFAULT_MAX_PASETO_BODY_BYTES,
    })?;
    if body_b64_len > DEFAULT_MAX_PASETO_BODY_BYTES {
        return Err(PrimitiveError::TokenTooLarge {
            actual: body_b64_len,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        });
    }
    let footer_b64_len = if footer.is_empty() {
        0
    } else {
        if footer.len() > DEFAULT_MAX_PASETO_FOOTER_BYTES {
            return Err(PrimitiveError::TokenTooLarge {
                actual: footer.len(),
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
            });
        }
        let encoded_len =
            base64url_encoded_len(footer.len()).ok_or(PrimitiveError::TokenTooLarge {
                actual: usize::MAX,
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
            })?;
        if encoded_len > DEFAULT_MAX_PASETO_FOOTER_BYTES {
            return Err(PrimitiveError::TokenTooLarge {
                actual: encoded_len,
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
            });
        }
        encoded_len
    };

    nonce.consume_with(|nonce_bytes| {
        let (enc_key, xnonce_bytes, auth_key) =
            derive_paseto_v4_local_keys(key, nonce_bytes, PrimitiveError::PasetoEncryptionFailed)?;

        let mut body_scratch = StackScratch::<MAX_DECODED_PASETO_BODY_BYTES>::new();
        let body = body_scratch
            .init_prefix_zeroed(body_len)
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        let ciphertext_end = PASETO_V4_LOCAL_NONCE_LEN + plaintext.len();
        body[..PASETO_V4_LOCAL_NONCE_LEN].copy_from_slice(nonce_bytes);
        body[PASETO_V4_LOCAL_NONCE_LEN..ciphertext_end].copy_from_slice(plaintext);

        let mut cipher = XChaCha20::new(enc_key.as_ref().into(), xnonce_bytes.as_ref().into());
        cipher
            .try_apply_keystream(&mut body[PASETO_V4_LOCAL_NONCE_LEN..ciphertext_end])
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;

        let tag = compute_paseto_v4_local_tag(
            &auth_key,
            nonce_bytes,
            &body[PASETO_V4_LOCAL_NONCE_LEN..ciphertext_end],
            footer,
            implicit_assertion,
            PrimitiveError::PasetoEncryptionFailed,
        )?;
        body[ciphertext_end..].copy_from_slice(tag.as_slice());

        let header_len = PASETO_V4_LOCAL_HEADER.len();
        let total_len = header_len
            .checked_add(body_b64_len)
            .and_then(|n| {
                if footer.is_empty() {
                    Some(n)
                } else {
                    n.checked_add(1)?.checked_add(footer_b64_len)
                }
            })
            .ok_or(PrimitiveError::PasetoEncryptionFailed)?;

        let mut out = Zeroizing::new(vec![0u8; total_len]);
        out[..header_len].copy_from_slice(PASETO_V4_LOCAL_HEADER.as_bytes());
        let body_end = header_len + body_b64_len;
        base64url_encode_into(body, &mut out[header_len..body_end])
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        if !footer.is_empty() {
            out[body_end] = b'.';
            base64url_encode_into(footer, &mut out[body_end + 1..])
                .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        }
        String::from_utf8(std::mem::take(&mut *out))
            .map(SecretString::new)
            .map_err(|err| {
                let mut bytes = err.into_bytes();
                bytes.zeroize();
                PrimitiveError::PasetoEncryptionFailed
            })
    })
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
    if token.len() > DEFAULT_MAX_PASETO_TOKEN_BYTES {
        return Err(PrimitiveError::TokenTooLarge {
            actual: token.len(),
            max: DEFAULT_MAX_PASETO_TOKEN_BYTES,
        });
    }

    let rest = token
        .strip_prefix(PASETO_V4_LOCAL_HEADER)
        .ok_or(PrimitiveError::InvalidPasetoHeader)?;

    let mut parts = rest.split('.');
    let body_b64 = parts.next().ok_or(PrimitiveError::MalformedToken)?;
    let footer_b64 = parts.next();
    if parts.next().is_some() || body_b64.is_empty() {
        return Err(PrimitiveError::MalformedToken);
    }
    if body_b64.len() > DEFAULT_MAX_PASETO_BODY_BYTES {
        return Err(PrimitiveError::TokenTooLarge {
            actual: body_b64.len(),
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        });
    }
    if let Some(encoded) = footer_b64 {
        if encoded.is_empty() {
            return Err(PrimitiveError::MalformedToken);
        }
        if encoded.len() > DEFAULT_MAX_PASETO_FOOTER_BYTES {
            return Err(PrimitiveError::TokenTooLarge {
                actual: encoded.len(),
                max: DEFAULT_MAX_PASETO_FOOTER_BYTES,
            });
        }
    }

    let footer_decoded_len = match footer_b64 {
        Some(encoded) => {
            base64url_decoded_len_exact(encoded.len()).ok_or(PrimitiveError::InvalidBase64Url)?
        }
        None => 0,
    };
    let body_decoded_len =
        base64url_decoded_len_exact(body_b64.len()).ok_or(PrimitiveError::InvalidBase64Url)?;
    // 32 بايت للـ nonce + 32 بايت لوسم BLAKE2b-256 كحد أدنى (64 بايت) قبل لمس المخازن
    if body_decoded_len < PASETO_V4_LOCAL_NONCE_LEN + PASETO_V4_LOCAL_TAG_LEN {
        return Err(PrimitiveError::PasetoPayloadTooShort);
    }

    let mut footer_scratch = StackScratch::<MAX_DECODED_PASETO_FOOTER_BYTES>::new();
    let footer_slice: &[u8] = match footer_b64 {
        Some(encoded) => {
            let footer_buf = footer_scratch
                .init_prefix_zeroed(footer_decoded_len)
                .map_err(|_| PrimitiveError::InvalidBase64Url)?;
            base64url_decode_into(encoded, footer_buf)?
        }
        None => &[],
    };

    let mut body_scratch = StackScratch::<MAX_DECODED_PASETO_BODY_BYTES>::new();
    let body_buf = body_scratch
        .init_prefix_zeroed(body_decoded_len)
        .map_err(|_| PrimitiveError::InvalidBase64Url)?;
    let body = base64url_decode_into(body_b64, body_buf)?;
    if body.len() < PASETO_V4_LOCAL_NONCE_LEN + PASETO_V4_LOCAL_TAG_LEN {
        return Err(PrimitiveError::PasetoPayloadTooShort);
    }

    let inbound_nonce = PasetoLocalInboundNonce::try_from_slice(&body[..PASETO_V4_LOCAL_NONCE_LEN])
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;
    let tag_offset = body.len() - PASETO_V4_LOCAL_TAG_LEN;
    let ciphertext = &body[PASETO_V4_LOCAL_NONCE_LEN..tag_offset];
    let tag = &body[tag_offset..];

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

    // التحقق ثابت الزمن من الوسم على المكدّس قبل فك التشفير وقبل أي تخصيص كومة (Encrypt-then-MAC)
    if !bool::from(expected_tag.as_slice().ct_eq(tag)) {
        return Err(PrimitiveError::PasetoDecryptionFailed);
    }

    let mut plaintext = Zeroizing::new(ciphertext.to_vec());
    let mut cipher = XChaCha20::new(enc_key.as_ref().into(), xnonce_bytes.as_ref().into());
    cipher
        .try_apply_keystream(&mut plaintext)
        .map_err(|_| PrimitiveError::PasetoDecryptionFailed)?;

    let footer = if footer_slice.is_empty() {
        Vec::new()
    } else {
        footer_slice.to_vec()
    };

    Ok((SecretBuffer::new(std::mem::take(&mut *plaintext)), footer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_mac_zeroize_on_drop_components() {
        use blake2::digest::CtOutput;
        use rl_test_utils::assert_zeroize_on_drop;

        // `blake2 0.11` with `zeroize` implements `ZeroizeOnDrop` directly on
        // `Blake2bMac` instances and their `CtOutput` wrappers.
        assert_zeroize_on_drop::<Blake2bMac256>();
        assert_zeroize_on_drop::<Blake2bMac448>();
        assert_zeroize_on_drop::<CtOutput<Blake2bMac256>>();
        assert_zeroize_on_drop::<CtOutput<Blake2bMac448>>();
    }

    #[test]
    fn seal_paseto_v4_local_enforces_body_and_footer_caps() {
        let key = PasetoLocalKey::new([0x33u8; 32]);

        // Max raw body bytes that encode within 64 KiB = (65536 / 4) * 3 = 49152 bytes.
        // Subtract 32 (nonce) + 32 (tag) = 49088 bytes max plaintext.
        let max_plaintext = vec![0xAAu8; (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3 - 64];
        let max_footer = vec![0xBBu8; (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3];
        let nonce_ok = PasetoLocalOutboundNonce::generate().unwrap();
        let sealed = seal_paseto_v4_local(&key, nonce_ok, &max_plaintext, &max_footer, b"ctx")
            .expect("exact boundary plaintext and footer must succeed");
        let (opened, opened_footer) = open_paseto_v4_local(&key, sealed.as_str(), b"ctx").unwrap();
        assert_eq!(opened.as_slice(), max_plaintext.as_slice());
        assert_eq!(opened_footer, max_footer);

        // One byte over the encoded body cap must fail with TokenTooLarge.
        let oversized_plaintext = vec![0xAAu8; (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3 - 63];
        let nonce_big_body = PasetoLocalOutboundNonce::generate().unwrap();
        assert!(matches!(
            seal_paseto_v4_local(&key, nonce_big_body, &oversized_plaintext, b"", b""),
            Err(PrimitiveError::TokenTooLarge {
                max: DEFAULT_MAX_PASETO_BODY_BYTES,
                ..
            })
        ));

        // One byte over the encoded footer cap must fail with TokenTooLarge.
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
