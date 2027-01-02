//! التوقيع غير المتماثل المتوافق سلكيًا مع مواصفة `PASETO v4.public` (`Ed25519` فوق `PAE([h, m, f, i])`).

use super::{
    DEFAULT_MAX_PASETO_BODY_BYTES, DEFAULT_MAX_PASETO_FOOTER_BYTES,
    PASETO_BODY_STACK_SCRATCH_BYTES, PASETO_FOOTER_STACK_SCRATCH_BYTES, PasetoScratchBuf,
    PasetoTokenLengths, compute_paseto_token_lengths, parse_paseto_v4_token,
};
use crate::encoding::{base64url_decode_into, base64url_encode_into};
use crate::{CanonicalEd25519Key, PrimitiveError, SecretStr, SecretString};
use ed25519_dalek::{Signature, Signer, SigningKey};
use stack_buf_primitives::StackScratch;
use zeroize::{Zeroize, Zeroizing};

/// ترويسة الرمز الموقَّع علنًا وفق مواصفة `PASETO v4.public`.
pub const PASETO_V4_PUBLIC_HEADER: &str = "v4.public.";

/// طول توقيع `Ed25519` في `PASETO v4.public` (64 بايت = 512-bit).
pub const PASETO_V4_PUBLIC_SIGNATURE_LEN: usize = 64;

/// السقف الأقصى الافتراضي لطول رمز `PASETO v4.public` كاملًا قبل التقسيم (`v4.public.<body>` أو `v4.public.<body>.<footer>`).
pub const DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES: usize = PASETO_V4_PUBLIC_HEADER.len()
    + DEFAULT_MAX_PASETO_BODY_BYTES
    + 1
    + DEFAULT_MAX_PASETO_FOOTER_BYTES;

/// المسار السريع على المكدس لترميز `PAE([h, m, f, i])` (4 KiB) مع التراجع التلقائي إلى `Zeroizing<Vec<u8>>`.
const PASETO_PUBLIC_PAE_STACK_SCRATCH_BYTES: usize = 4096;

fn compute_paseto_public_lengths(
    message_len: usize,
    footer_len: usize,
) -> Result<PasetoTokenLengths, PrimitiveError> {
    let body_len = message_len
        .checked_add(PASETO_V4_PUBLIC_SIGNATURE_LEN)
        .ok_or(PrimitiveError::TokenTooLarge {
            actual: usize::MAX,
            max: DEFAULT_MAX_PASETO_BODY_BYTES,
        })?;
    compute_paseto_token_lengths(
        PASETO_V4_PUBLIC_HEADER.len(),
        body_len,
        footer_len,
        PrimitiveError::PasetoSigningFailed,
    )
}

fn compute_pae_len(pieces: &[&[u8]]) -> Result<usize, PrimitiveError> {
    let mut total = 8usize;
    for piece in pieces {
        total = total
            .checked_add(8)
            .and_then(|n| n.checked_add(piece.len()))
            .ok_or(PrimitiveError::PaeLengthOverflow)?;
    }
    Ok(total)
}

fn write_pae_into(
    pieces: &[&[u8]],
    dst: &mut [u8],
    on_err: PrimitiveError,
) -> Result<(), PrimitiveError> {
    let (count_dst, mut rest) = dst.split_at_mut_checked(8).ok_or(on_err)?;
    count_dst.copy_from_slice(&(pieces.len() as u64).to_le_bytes());
    for piece in pieces {
        let (len_dst, after_len) = rest.split_at_mut_checked(8).ok_or(on_err)?;
        len_dst.copy_from_slice(&(piece.len() as u64).to_le_bytes());
        let (piece_dst, next_rest) = after_len.split_at_mut_checked(piece.len()).ok_or(on_err)?;
        piece_dst.copy_from_slice(piece);
        rest = next_rest;
    }
    Ok(())
}

fn with_verified_paseto_v4_public<T>(
    verifying_key: &CanonicalEd25519Key,
    token: &str,
    implicit_assertion: &[u8],
    on_verified: impl FnOnce(&[u8], &[u8]) -> Result<T, PrimitiveError>,
) -> Result<T, PrimitiveError> {
    let parsed = parse_paseto_v4_token(
        token,
        PASETO_V4_PUBLIC_HEADER,
        DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES,
        PASETO_V4_PUBLIC_SIGNATURE_LEN,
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
    if body.len() < PASETO_V4_PUBLIC_SIGNATURE_LEN {
        return Err(PrimitiveError::PasetoPayloadTooShort);
    }

    let sig_offset = body
        .len()
        .checked_sub(PASETO_V4_PUBLIC_SIGNATURE_LEN)
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;
    let (message, sig_bytes) = body
        .split_at_checked(sig_offset)
        .ok_or(PrimitiveError::PasetoPayloadTooShort)?;
    let signature =
        Signature::from_slice(sig_bytes).map_err(|_| PrimitiveError::PasetoVerificationFailed)?;

    let pae_pieces: [&[u8]; 4] = [
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        message,
        footer_slice,
        implicit_assertion,
    ];
    let pae_len = compute_pae_len(&pae_pieces)?;
    let mut pae_stack = StackScratch::<PASETO_PUBLIC_PAE_STACK_SCRATCH_BYTES>::new();
    let mut pae_scratch = PasetoScratchBuf::alloc(
        &mut pae_stack,
        pae_len,
        PrimitiveError::PasetoVerificationFailed,
    )?;
    let pae_buf = pae_scratch.as_mut_slice();
    write_pae_into(
        &pae_pieces,
        pae_buf,
        PrimitiveError::PasetoVerificationFailed,
    )?;

    // التحقق الصارم من توقيع Ed25519 (يرفض التواقيع القابلة للطرق والمفاتيح غير القانونية)
    // قبل كتابة أي بايت في مخازن مخرجات المستدعي.
    verifying_key
        .verifying_key()
        .verify_strict(pae_buf, &signature)
        .map_err(|_| PrimitiveError::PasetoVerificationFailed)?;

    on_verified(message, footer_slice)
}

/// يوقّع رسالة في رمز `PASETO v4.public` مباشرةً داخل مخزن مخرجات المستدعي (`out`) بصفر تخصيصات كومة
/// لرموز الجلسات القياسية، عبر `Ed25519` فوق `PAE([h, m, f, i])`.
pub fn sign_paseto_v4_public_into<'a>(
    signing_key: &SigningKey,
    message: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
    out: &'a mut [u8],
) -> Result<SecretStr<'a>, PrimitiveError> {
    let lengths = compute_paseto_public_lengths(message.len(), footer.len())?;
    let actual_len = out.len();
    let dst = out
        .get_mut(..lengths.total_len)
        .ok_or(PrimitiveError::OutputBufferTooSmall {
            required: lengths.total_len,
            actual: actual_len,
        })?;

    let pae_pieces: [&[u8]; 4] = [
        PASETO_V4_PUBLIC_HEADER.as_bytes(),
        message,
        footer,
        implicit_assertion,
    ];
    let pae_len = compute_pae_len(&pae_pieces)?;
    let mut pae_stack = StackScratch::<PASETO_PUBLIC_PAE_STACK_SCRATCH_BYTES>::new();
    let mut pae_scratch =
        PasetoScratchBuf::alloc(&mut pae_stack, pae_len, PrimitiveError::PasetoSigningFailed)?;
    let pae_buf = pae_scratch.as_mut_slice();
    write_pae_into(&pae_pieces, pae_buf, PrimitiveError::PasetoSigningFailed)?;

    let signature = signing_key.sign(pae_buf).to_bytes();

    let mut body_stack = StackScratch::<PASETO_BODY_STACK_SCRATCH_BYTES>::new();
    let mut body_scratch = PasetoScratchBuf::alloc(
        &mut body_stack,
        lengths.body_len,
        PrimitiveError::PasetoSigningFailed,
    )?;
    let body = body_scratch.as_mut_slice();
    let (body_msg, body_sig) = body
        .split_at_mut_checked(message.len())
        .ok_or(PrimitiveError::PasetoSigningFailed)?;
    body_msg.copy_from_slice(message);
    body_sig.copy_from_slice(&signature);

    let header_len = PASETO_V4_PUBLIC_HEADER.len();
    let (dst_header, dst_after_header) = dst
        .split_at_mut_checked(header_len)
        .ok_or(PrimitiveError::PasetoSigningFailed)?;
    dst_header.copy_from_slice(PASETO_V4_PUBLIC_HEADER.as_bytes());
    let (dst_body, dst_footer_part) = dst_after_header
        .split_at_mut_checked(lengths.body_b64_len)
        .ok_or(PrimitiveError::PasetoSigningFailed)?;
    base64url_encode_into(body, dst_body).map_err(|_| PrimitiveError::PasetoSigningFailed)?;
    if !footer.is_empty() {
        let (dot, dst_footer) = dst_footer_part
            .split_first_mut()
            .ok_or(PrimitiveError::PasetoSigningFailed)?;
        *dot = b'.';
        base64url_encode_into(footer, dst_footer)
            .map_err(|_| PrimitiveError::PasetoSigningFailed)?;
    }

    std::str::from_utf8(dst)
        .map(SecretStr::new)
        .map_err(|_| PrimitiveError::PasetoSigningFailed)
}

/// يوقّع رسالة في رمز عام متوافق سلكيًا مع مواصفة `PASETO v4.public` عبر `Ed25519`
/// فوق `PAE([h, m, f, i])` ويعيده داخل [`SecretString`].
pub fn sign_paseto_v4_public(
    signing_key: &SigningKey,
    message: &[u8],
    footer: &[u8],
    implicit_assertion: &[u8],
) -> Result<SecretString, PrimitiveError> {
    let lengths = compute_paseto_public_lengths(message.len(), footer.len())?;
    let mut out = Zeroizing::new(vec![0u8; lengths.total_len]);
    let _ = sign_paseto_v4_public_into(signing_key, message, footer, implicit_assertion, &mut out)?;
    String::from_utf8(std::mem::take(&mut *out))
        .map(SecretString::new)
        .map_err(|err| {
            let mut bytes = err.into_bytes();
            bytes.zeroize();
            PrimitiveError::PasetoSigningFailed
        })
}

/// يتحقق من رمز `PASETO v4.public` مباشرةً في مخزني المستدعي (`message_out` و `footer_out`)
/// بصفر تخصيصات كومة لرموز الجلسات القياسية، عبر [`CanonicalEd25519Key`] و `verify_strict`.
///
/// لا يُكتب أي بايت في `message_out` أو `footer_out` قبل نجاح التحقق التشفيري من التوقيع.
pub fn verify_paseto_v4_public_into<'a>(
    verifying_key: &CanonicalEd25519Key,
    token: &str,
    implicit_assertion: &[u8],
    message_out: &'a mut [u8],
    footer_out: &'a mut [u8],
) -> Result<(&'a [u8], &'a [u8]), PrimitiveError> {
    let (msg_len, footer_len) = with_verified_paseto_v4_public(
        verifying_key,
        token,
        implicit_assertion,
        |message, footer_slice| {
            let msg_cap = message_out.len();
            let msg_dst = message_out.get_mut(..message.len()).ok_or(
                PrimitiveError::OutputBufferTooSmall {
                    required: message.len(),
                    actual: msg_cap,
                },
            )?;
            let footer_cap = footer_out.len();
            let footer_dst = footer_out.get_mut(..footer_slice.len()).ok_or(
                PrimitiveError::OutputBufferTooSmall {
                    required: footer_slice.len(),
                    actual: footer_cap,
                },
            )?;
            msg_dst.copy_from_slice(message);
            footer_dst.copy_from_slice(footer_slice);
            Ok((message.len(), footer_slice.len()))
        },
    )?;

    let msg = message_out
        .get(..msg_len)
        .ok_or(PrimitiveError::PasetoVerificationFailed)?;
    let ft = footer_out
        .get(..footer_len)
        .ok_or(PrimitiveError::PasetoVerificationFailed)?;
    Ok((msg, ft))
}

/// يتحقق بصرامة من رمز `PASETO v4.public` عبر [`CanonicalEd25519Key`] و `verify_strict`
/// فوق `PAE([h, m, f, i])` ويعيد `(message, footer)`.
pub fn verify_paseto_v4_public(
    verifying_key: &CanonicalEd25519Key,
    token: &str,
    implicit_assertion: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), PrimitiveError> {
    with_verified_paseto_v4_public(
        verifying_key,
        token,
        implicit_assertion,
        |message, footer_slice| {
            let footer = if footer_slice.is_empty() {
                Vec::new()
            } else {
                footer_slice.to_vec()
            };
            Ok((message.to_vec(), footer))
        },
    )
}
