//! التشفير المصادَق المتوافق سلكيًا مع مواصفة `PASETO v4.local`.

use crate::encoding::{
    base64url_decode_into, base64url_decoded_len_exact, base64url_encode_into,
    base64url_encoded_len,
};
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

/// المسار السريع على المكدس لجسم `PASETO v4.local` المفكوك (2 KiB) مع التراجع التلقائي إلى `Zeroizing<Vec<u8>>`.
const PASETO_BODY_STACK_SCRATCH_BYTES: usize = 2048;

/// المسار السريع على المكدس لتذييل `PASETO v4.local` المفكوك (512 B) مع التراجع التلقائي إلى `Zeroizing<Vec<u8>>`.
const PASETO_FOOTER_STACK_SCRATCH_BYTES: usize = 512;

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

/// مخزن مؤقت هجين يصفّر نفسه عند الإسقاط: يستخدم المكدس (`StackScratch<N>`) لرموز الجلسات القياسية
/// ويتراجع إلى `Zeroizing<Vec<u8>>` على الكومة فقط عند تجاوز `N` ضمن الحدود المعتمدة.
enum PasetoScratchBuf<'a> {
    Stack(&'a mut [u8]),
    Heap(Zeroizing<Vec<u8>>),
}

impl<'a> PasetoScratchBuf<'a> {
    fn alloc<const N: usize>(
        stack: &'a mut StackScratch<N>,
        len: usize,
        on_err: PrimitiveError,
    ) -> Result<Self, PrimitiveError> {
        if len <= N {
            let buf = stack.init_prefix_zeroed(len).map_err(|_| on_err)?;
            Ok(Self::Stack(buf))
        } else {
            let mut heap = Vec::new();
            heap.try_reserve_exact(len).map_err(|_| on_err)?;
            heap.resize(len, 0u8);
            Ok(Self::Heap(Zeroizing::new(heap)))
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Stack(buf) => buf,
            Self::Heap(vec) => vec.as_mut_slice(),
        }
    }
}

struct PasetoSealLengths {
    body_len: usize,
    body_b64_len: usize,
    total_len: usize,
}

struct ParsedPasetoToken<'a> {
    body_b64: &'a str,
    footer_b64: Option<&'a str>,
    body_decoded_len: usize,
    footer_decoded_len: usize,
}

fn check_encoded_cap(
    raw_len: usize,
    max_raw: usize,
    max_b64: usize,
) -> Result<usize, PrimitiveError> {
    let encoded_len = base64url_encoded_len(raw_len).ok_or(PrimitiveError::TokenTooLarge {
        actual: usize::MAX,
        max: max_b64,
    })?;
    if raw_len > max_raw || encoded_len > max_b64 {
        return Err(PrimitiveError::TokenTooLarge {
            actual: encoded_len,
            max: max_b64,
        });
    }
    Ok(encoded_len)
}

fn compute_paseto_seal_lengths(
    plaintext_len: usize,
    footer_len: usize,
) -> Result<PasetoSealLengths, PrimitiveError> {
    let body_len = PASETO_V4_LOCAL_NONCE_LEN
        .checked_add(plaintext_len)
        .and_then(|n| n.checked_add(PASETO_V4_LOCAL_TAG_LEN))
        .ok_or(PrimitiveError::TokenTooLarge {
            actual: usize::MAX,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        })?;
    let body_b64_len = check_encoded_cap(
        body_len,
        MAX_DECODED_PASETO_BODY_BYTES,
        DEFAULT_MAX_PASETO_BODY_BYTES,
    )?;
    let footer_b64_len = if footer_len == 0 {
        0
    } else {
        check_encoded_cap(
            footer_len,
            MAX_DECODED_PASETO_FOOTER_BYTES,
            DEFAULT_MAX_PASETO_FOOTER_BYTES,
        )?
    };
    let total_len = PASETO_V4_LOCAL_HEADER
        .len()
        .checked_add(body_b64_len)
        .and_then(|n| {
            if footer_len == 0 {
                Some(n)
            } else {
                n.checked_add(1)?.checked_add(footer_b64_len)
            }
        })
        .ok_or(PrimitiveError::PasetoEncryptionFailed)?;

    Ok(PasetoSealLengths {
        body_len,
        body_b64_len,
        total_len,
    })
}

fn parse_paseto_v4_local_token(token: &str) -> Result<ParsedPasetoToken<'_>, PrimitiveError> {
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

    Ok(ParsedPasetoToken {
        body_b64,
        footer_b64,
        body_decoded_len,
        footer_decoded_len,
    })
}

fn with_verified_paseto_v4_local<T>(
    key: &PasetoLocalKey,
    token: &str,
    implicit_assertion: &[u8],
    on_verified: impl FnOnce(&[u8], &[u8], &[u8; 32], &[u8; 24]) -> Result<T, PrimitiveError>,
) -> Result<T, PrimitiveError> {
    let parsed = parse_paseto_v4_local_token(token)?;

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

    let mut enc_key = Zeroizing::new([0u8; 32]);
    enc_key.copy_from_slice(&tmp[..32]);

    let mut xnonce = Zeroizing::new([0u8; 24]);
    xnonce.copy_from_slice(&tmp[32..56]);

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
    if out.len() < lengths.total_len {
        return Err(PrimitiveError::OutputBufferTooSmall {
            required: lengths.total_len,
            actual: out.len(),
        });
    }
    let dst = &mut out[..lengths.total_len];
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
        dst[..header_len].copy_from_slice(PASETO_V4_LOCAL_HEADER.as_bytes());
        let body_end = header_len + lengths.body_b64_len;
        base64url_encode_into(body, &mut dst[header_len..body_end])
            .map_err(|_| PrimitiveError::PasetoEncryptionFailed)?;
        if !footer.is_empty() {
            dst[body_end] = b'.';
            base64url_encode_into(footer, &mut dst[body_end + 1..])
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
            if plaintext_out.len() < ciphertext.len() {
                return Err(PrimitiveError::OutputBufferTooSmall {
                    required: ciphertext.len(),
                    actual: plaintext_out.len(),
                });
            }
            if footer_out.len() < footer_slice.len() {
                return Err(PrimitiveError::OutputBufferTooSmall {
                    required: footer_slice.len(),
                    actual: footer_out.len(),
                });
            }

            let pt_dst = &mut plaintext_out[..ciphertext.len()];
            pt_dst.copy_from_slice(ciphertext);
            let mut cipher = XChaCha20::new(enc_key.into(), xnonce_bytes.into());
            if cipher.try_apply_keystream(pt_dst).is_err() {
                pt_dst.zeroize();
                return Err(PrimitiveError::PasetoDecryptionFailed);
            }
            footer_out[..footer_slice.len()].copy_from_slice(footer_slice);
            Ok((ciphertext.len(), footer_slice.len()))
        },
    )?;

    Ok((&plaintext_out[..pt_len], &footer_out[..footer_len]))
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
