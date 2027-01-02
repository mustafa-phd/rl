//! Zero-allocation PDF container framing validation (`%PDF-1.x`/`%PDF-2.x`,
//! structural object markers, `startxref`, and `%%EOF` trailer).

use crate::{MediaLimits, MediaValidationError};

pub(crate) const PDF_MAGIC: &[u8; 5] = b"%PDF-";

fn rfind_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .rposition(|window| window == needle)
}

fn is_pdf_whitespace(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\r' | b'\n' | 0x00 | 0x0C)
}

fn is_pdf_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn is_pdf_boundary(byte: u8) -> bool {
    is_pdf_whitespace(byte) || is_pdf_delimiter(byte)
}

/// Scans `body` in a single zero-allocation pass for a valid indirect object header
/// (`<decimal_obj_num> <ws> <decimal_gen_num> <ws> obj<boundary>`) occurring strictly
/// before a matching bounded `endobj` token.
fn has_valid_indirect_object(body: &[u8]) -> bool {
    let mut i = 0usize;
    let mut obj_header_end: Option<usize> = None;

    while let Some(&b) = body.get(i) {
        if i > 0 && !body.get(i - 1).is_some_and(|&prev| is_pdf_boundary(prev)) {
            i += 1;
            continue;
        }
        if !b.is_ascii_digit() {
            i += 1;
            continue;
        }
        let mut cursor = i;
        while body.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let ws1_start = cursor;
        while body.get(cursor).is_some_and(|&c| is_pdf_whitespace(c)) {
            cursor += 1;
        }
        if cursor == ws1_start || !body.get(cursor).is_some_and(u8::is_ascii_digit) {
            i += 1;
            continue;
        }
        while body.get(cursor).is_some_and(u8::is_ascii_digit) {
            cursor += 1;
        }
        let ws2_start = cursor;
        while body.get(cursor).is_some_and(|&c| is_pdf_whitespace(c)) {
            cursor += 1;
        }
        if cursor == ws2_start || body.get(cursor..cursor + 3) != Some(b"obj".as_slice()) {
            i += 1;
            continue;
        }
        let after_obj = cursor + 3;
        if body.get(after_obj).is_none_or(|&c| is_pdf_boundary(c)) {
            obj_header_end = Some(after_obj);
            break;
        }
        i += 1;
    }

    let Some(search_start) = obj_header_end else {
        return false;
    };

    let Some(rest) = body.get(search_start..) else {
        return false;
    };
    let needle = b"endobj";
    for (offset, window) in rest.windows(needle.len()).enumerate() {
        if window != needle {
            continue;
        }
        let left_ok = offset == 0 || rest.get(offset - 1).is_some_and(|&c| is_pdf_boundary(c));
        let right_ok = rest
            .get(offset + needle.len())
            .is_none_or(|&c| is_pdf_boundary(c));
        if left_ok && right_ok {
            return true;
        }
    }
    false
}

/// Validates minimal PDF framing in a zero-allocation pass:
/// 1. Enforces `limits.check_payload_size(bytes)`.
/// 2. Checks the `%PDF-X.Y` version header (`1.0`–`1.7` or `2.0`–`2.9`) followed by CR/LF.
/// 3. Requires a trailing `%%EOF` marker (allowing trailing ASCII whitespace only).
/// 4. Requires a `startxref` marker followed by a decimal offset before `%%EOF`.
/// 5. Requires a valid indirect object header (`N G obj`) strictly before a matching `endobj`.
pub(crate) fn validate_pdf_framing(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<(), MediaValidationError> {
    limits.check_payload_size(bytes)?;

    let &[
        b'%',
        b'P',
        b'D',
        b'F',
        b'-',
        major,
        b'.',
        minor,
        line_break,
        ..,
    ] = bytes
    else {
        return Err(MediaValidationError::MalformedPdf);
    };
    if !matches!(major, b'1' | b'2')
        || !minor.is_ascii_digit()
        || !matches!(line_break, b'\r' | b'\n')
    {
        return Err(MediaValidationError::MalformedPdf);
    }

    let mut trimmed_end = bytes.len();
    while trimmed_end > 0
        && bytes
            .get(trimmed_end - 1)
            .is_some_and(|&c| is_pdf_whitespace(c))
    {
        trimmed_end -= 1;
    }
    let trimmed = bytes
        .get(..trimmed_end)
        .ok_or(MediaValidationError::MalformedPdf)?;
    let Some(before_eof) = trimmed.strip_suffix(b"%%EOF") else {
        return Err(MediaValidationError::MalformedPdf);
    };

    let Some(startxref_pos) = rfind_subslice(before_eof, b"startxref") else {
        return Err(MediaValidationError::MalformedPdf);
    };
    let after_startxref = before_eof
        .get(startxref_pos + b"startxref".len()..)
        .ok_or(MediaValidationError::MalformedPdf)?;
    let mut saw_digit = false;
    for &byte in after_startxref {
        if byte.is_ascii_digit() {
            saw_digit = true;
        } else if !is_pdf_whitespace(byte) {
            return Err(MediaValidationError::MalformedPdf);
        }
    }
    if !saw_digit {
        return Err(MediaValidationError::MalformedPdf);
    }

    let body = before_eof
        .get(9..startxref_pos)
        .ok_or(MediaValidationError::MalformedPdf)?;
    if !has_valid_indirect_object(body) {
        return Err(MediaValidationError::MalformedPdf);
    }

    Ok(())
}
