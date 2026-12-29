//! بدائيات `PASETO v4` المتوافقة سلكيًا (`v4.local` و `v4.public`) مع مخازن مكدس صفريّة التخصيص.

mod local;
mod public;

pub use local::{
    DEFAULT_MAX_PASETO_TOKEN_BYTES, PASETO_V4_LOCAL_HEADER, PASETO_V4_LOCAL_NONCE_LEN,
    open_paseto_v4_local, open_paseto_v4_local_into, seal_paseto_v4_local,
    seal_paseto_v4_local_into,
};
pub use public::{
    DEFAULT_MAX_PASETO_PUBLIC_TOKEN_BYTES, PASETO_V4_PUBLIC_HEADER, PASETO_V4_PUBLIC_SIGNATURE_LEN,
    sign_paseto_v4_public, sign_paseto_v4_public_into, verify_paseto_v4_public,
    verify_paseto_v4_public_into,
};

use crate::PrimitiveError;
use crate::encoding::{base64url_decoded_len_exact, base64url_encoded_len};
use stack_buf_primitives::StackScratch;
use zeroize::Zeroizing;

/// السقف الأقصى الافتراضي لطول جسم `PASETO v4` المرمَّز بـ `Base64url` قبل فك الترميز (64 KiB).
pub const DEFAULT_MAX_PASETO_BODY_BYTES: usize = 64 * 1024;

/// السقف الأقصى الافتراضي لطول تذييل `PASETO v4` المرمَّز بـ `Base64url` قبل فك الترميز (4 KiB).
pub const DEFAULT_MAX_PASETO_FOOTER_BYTES: usize = 4 * 1024;

/// المسار السريع على المكدس لجسم `PASETO v4` المفكوك (2 KiB) مع التراجع التلقائي إلى `Zeroizing<Vec<u8>>`.
pub(super) const PASETO_BODY_STACK_SCRATCH_BYTES: usize = 2048;

/// المسار السريع على المكدس لتذييل `PASETO v4` المفكوك (512 B) مع التراجع التلقائي إلى `Zeroizing<Vec<u8>>`.
pub(super) const PASETO_FOOTER_STACK_SCRATCH_BYTES: usize = 512;

/// السقف الأقصى لطول جسم `PASETO v4` بعد فك `Base64url` (48 KiB = 49,152 بايت).
pub(super) const MAX_DECODED_PASETO_BODY_BYTES: usize = (DEFAULT_MAX_PASETO_BODY_BYTES / 4) * 3;

/// السقف الأقصى لطول تذييل `PASETO v4` بعد فك `Base64url` (3 KiB = 3,072 بايت).
pub(super) const MAX_DECODED_PASETO_FOOTER_BYTES: usize = (DEFAULT_MAX_PASETO_FOOTER_BYTES / 4) * 3;

/// مخزن مؤقت هجين يصفّر نفسه عند الإسقاط: يستخدم المكدس (`StackScratch<N>`) لرموز الجلسات القياسية
/// ويتراجع إلى `Zeroizing<Vec<u8>>` على الكومة فقط عند تجاوز `N` ضمن الحدود المعتمدة.
pub(super) enum PasetoScratchBuf<'a> {
    Stack(&'a mut [u8]),
    Heap(Zeroizing<Vec<u8>>),
}

impl<'a> PasetoScratchBuf<'a> {
    pub(super) fn alloc<const N: usize>(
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

    pub(super) fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Stack(buf) => buf,
            Self::Heap(vec) => vec.as_mut_slice(),
        }
    }
}

pub(super) struct PasetoTokenLengths {
    pub(super) body_len: usize,
    pub(super) body_b64_len: usize,
    pub(super) total_len: usize,
}

pub(super) struct ParsedPasetoToken<'a> {
    pub(super) body_b64: &'a str,
    pub(super) footer_b64: Option<&'a str>,
    pub(super) body_decoded_len: usize,
    pub(super) footer_decoded_len: usize,
}

pub(super) fn check_encoded_cap(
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

pub(super) fn compute_paseto_token_lengths(
    header_len: usize,
    body_len: usize,
    footer_len: usize,
    on_overflow: PrimitiveError,
) -> Result<PasetoTokenLengths, PrimitiveError> {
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
    let total_len = header_len
        .checked_add(body_b64_len)
        .and_then(|n| {
            if footer_len == 0 {
                Some(n)
            } else {
                n.checked_add(1)?.checked_add(footer_b64_len)
            }
        })
        .ok_or(on_overflow)?;

    Ok(PasetoTokenLengths {
        body_len,
        body_b64_len,
        total_len,
    })
}

pub(super) fn parse_paseto_v4_token<'a>(
    token: &'a str,
    header: &str,
    max_token_bytes: usize,
    min_decoded_body_len: usize,
) -> Result<ParsedPasetoToken<'a>, PrimitiveError> {
    if token.len() > max_token_bytes {
        return Err(PrimitiveError::TokenTooLarge {
            actual: token.len(),
            max: max_token_bytes,
        });
    }

    let rest = token
        .strip_prefix(header)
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
    if body_decoded_len < min_decoded_body_len {
        return Err(PrimitiveError::PasetoPayloadTooShort);
    }

    Ok(ParsedPasetoToken {
        body_b64,
        footer_b64,
        body_decoded_len,
        footer_decoded_len,
    })
}
