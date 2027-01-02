//! دوال ترميز وفك ترميز وضع `application/grpc-web-text` عبر Base64 القياسي المبطَّن (RFC 4648).

use token_primitives::{base64_decode_into, base64_encode};

use super::{
    GrpcWebDecodeLimits, GrpcWebError, GrpcWebFrame, GrpcWebFrameIter, encode_grpc_web_frames,
};

/// يرمّز الإطارات لوضع `application/grpc-web-text` عبر Base64 القياسي المبطَّن (RFC 4648).
pub fn encode_grpc_web_text_demo(frames: &[GrpcWebFrame]) -> Result<String, GrpcWebError> {
    let raw = encode_grpc_web_frames(frames)?;
    Ok(base64_encode(&raw))
}

/// يحسب الطول الدقيق بالبايتات الناتج عن فك كتلة Base64 قياسية مبطَّنة في زمن `O(1)`
/// دون أي تخصيص، مع رفض أنماط الحشو غير الصالحة مثل `====` أو `AA=A`.
pub(super) fn exact_base64_decoded_len(block: &[u8]) -> Result<usize, GrpcWebError> {
    if !block.len().is_multiple_of(4) {
        return Err(GrpcWebError::InvalidBase64);
    }
    if block.is_empty() {
        return Ok(0);
    }

    let Some(&[b0, b1, b2, b3]) = block.last_chunk::<4>() else {
        return Ok(0);
    };
    let padding = match (b0 == b'=', b1 == b'=', b2 == b'=', b3 == b'=') {
        (false, false, false, false) => 0,
        (false, false, false, true) => 1,
        (false, false, true, true) => 2,
        _ => return Err(GrpcWebError::InvalidBase64),
    };

    Ok((block.len() / 4) * 3 - padding)
}

/// يحسب الطول الكلي المفكّك لجميع كتل Base64 المبطَّنة المتلاصقة ويتحقق من حد `max_total_bytes`
/// قبل أي تخصيص أو تغيير حجم للمخزن.
fn exact_grpc_web_text_decoded_len(
    bytes: &[u8],
    max_total_bytes: usize,
) -> Result<usize, GrpcWebError> {
    let mut total_decoded = 0usize;
    let mut block_start = 0usize;

    let (chunks, _) = bytes.as_chunks::<4>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        if chunk.contains(&b'=') {
            let block_end = (chunk_idx + 1) * 4;
            let block = bytes
                .get(block_start..block_end)
                .ok_or(GrpcWebError::InvalidBase64)?;
            let decoded_len = exact_base64_decoded_len(block)?;
            total_decoded = total_decoded.saturating_add(decoded_len);
            if total_decoded > max_total_bytes {
                return Err(GrpcWebError::TotalBytesExceeded {
                    total: total_decoded,
                    max: max_total_bytes,
                });
            }
            block_start = block_end;
        }
    }

    if let Some(tail) = bytes.get(block_start..).filter(|s| !s.is_empty()) {
        let decoded_len = exact_base64_decoded_len(tail)?;
        total_decoded = total_decoded.saturating_add(decoded_len);
        if total_decoded > max_total_bytes {
            return Err(GrpcWebError::TotalBytesExceeded {
                total: total_decoded,
                max: max_total_bytes,
            });
        }
    }

    Ok(total_decoded)
}

/// يفك ترميز وضع `application/grpc-web-text` (كتلة واحدة أو كتل Base64 قياسية مبطَّنة متلاصقة)
/// مباشرةً داخل مخزن المستدعي `buf` بعد حساب الطول الكلي مسبقًا (دون إعادة تخصيص لكل كتلة)،
/// ويعيد مكرّر [`GrpcWebFrameIter`] صفري النسخ فوق إطارات [`super::GrpcWebFrameRef`] المستعارة من `buf`.
pub fn decode_grpc_web_text_into<'a>(
    encoded: &str,
    limits: GrpcWebDecodeLimits,
    buf: &'a mut Vec<u8>,
) -> Result<GrpcWebFrameIter<'a>, GrpcWebError> {
    buf.clear();
    if !encoded.is_ascii() || !encoded.len().is_multiple_of(4) {
        return Err(GrpcWebError::InvalidBase64);
    }

    // كل مجموعة 4 محارف Base64 مبطَّنة تفك إلى بايت واحد على الأقل؛ رفض سريع O(1) للمدخلات العملاقة.
    let min_decoded_bytes = encoded.len() / 4;
    if min_decoded_bytes > limits.max_total_bytes() {
        return Err(GrpcWebError::TotalBytesExceeded {
            total: min_decoded_bytes,
            max: limits.max_total_bytes(),
        });
    }

    let bytes = encoded.as_bytes();
    let total_decoded = exact_grpc_web_text_decoded_len(bytes, limits.max_total_bytes())?;
    if total_decoded > 0 {
        buf.resize(total_decoded, 0);
    }

    let mut block_start = 0usize;
    let mut write_offset = 0usize;
    let (chunks, _) = bytes.as_chunks::<4>();
    for (chunk_idx, chunk) in chunks.iter().enumerate() {
        if chunk.contains(&b'=') {
            let block_end = (chunk_idx + 1) * 4;
            let Some(block) = bytes.get(block_start..block_end) else {
                buf.clear();
                return Err(GrpcWebError::InvalidBase64);
            };
            let decoded_len = exact_base64_decoded_len(block)?;
            let Some(dst) = buf.get_mut(write_offset..write_offset + decoded_len) else {
                buf.clear();
                return Err(GrpcWebError::InvalidBase64);
            };
            let Ok(decoded) = base64_decode_into(block, dst) else {
                buf.clear();
                return Err(GrpcWebError::InvalidBase64);
            };
            debug_assert_eq!(decoded.len(), decoded_len);
            write_offset += decoded_len;
            block_start = block_end;
        }
    }

    if let Some(block) = bytes.get(block_start..).filter(|s| !s.is_empty()) {
        let decoded_len = exact_base64_decoded_len(block)?;
        let Some(dst) = buf.get_mut(write_offset..write_offset + decoded_len) else {
            buf.clear();
            return Err(GrpcWebError::InvalidBase64);
        };
        let Ok(decoded) = base64_decode_into(block, dst) else {
            buf.clear();
            return Err(GrpcWebError::InvalidBase64);
        };
        debug_assert_eq!(decoded.len(), decoded_len);
        write_offset += decoded_len;
    }

    debug_assert_eq!(write_offset, total_decoded);
    GrpcWebFrameIter::new(buf.as_slice(), limits)
}

/// يفك ترميز وضع `application/grpc-web-text` (كتلة واحدة أو كتل Base64 قياسية مبطَّنة متلاصقة)
/// مع تطبيق حدود فك الترميز الصريحة.
pub fn decode_grpc_web_text_demo(
    encoded: &str,
    limits: GrpcWebDecodeLimits,
) -> Result<Vec<GrpcWebFrame>, GrpcWebError> {
    let mut raw = Vec::new();
    let mut frames = Vec::new();
    for frame in decode_grpc_web_text_into(encoded, limits, &mut raw)? {
        frames.push(frame?.to_owned_frame());
    }
    Ok(frames)
}
