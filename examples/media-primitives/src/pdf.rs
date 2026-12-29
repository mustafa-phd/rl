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
    let len = body.len();
    let mut i = 0usize;
    let mut obj_header_end: Option<usize> = None;

    while i < len {
        if i > 0 && !is_pdf_boundary(body[i - 1]) {
            i += 1;
            continue;
        }
        if !body[i].is_ascii_digit() {
            i += 1;
            continue;
        }
        let mut cursor = i;
        while cursor < len && body[cursor].is_ascii_digit() {
            cursor += 1;
        }
        let ws1_start = cursor;
        while cursor < len && is_pdf_whitespace(body[cursor]) {
            cursor += 1;
        }
        if cursor == ws1_start || cursor >= len || !body[cursor].is_ascii_digit() {
            i += 1;
            continue;
        }
        while cursor < len && body[cursor].is_ascii_digit() {
            cursor += 1;
        }
        let ws2_start = cursor;
        while cursor < len && is_pdf_whitespace(body[cursor]) {
            cursor += 1;
        }
        if cursor == ws2_start || cursor + 3 > len || &body[cursor..cursor + 3] != b"obj" {
            i += 1;
            continue;
        }
        let after_obj = cursor + 3;
        if after_obj == len || is_pdf_boundary(body[after_obj]) {
            obj_header_end = Some(after_obj);
            break;
        }
        i += 1;
    }

    let Some(search_start) = obj_header_end else {
        return false;
    };

    let rest = &body[search_start..];
    let needle = b"endobj";
    if rest.len() < needle.len() {
        return false;
    }
    for offset in 0..=rest.len() - needle.len() {
        if &rest[offset..offset + needle.len()] != needle {
            continue;
        }
        let left_ok = offset == 0 || is_pdf_boundary(rest[offset - 1]);
        let right_idx = offset + needle.len();
        let right_ok = right_idx == rest.len() || is_pdf_boundary(rest[right_idx]);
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

    if bytes.len() < 9 || !bytes.starts_with(PDF_MAGIC) {
        return Err(MediaValidationError::MalformedPdf);
    }
    let major = bytes[5];
    let dot = bytes[6];
    let minor = bytes[7];
    let line_break = bytes[8];
    if !matches!(major, b'1' | b'2')
        || dot != b'.'
        || !minor.is_ascii_digit()
        || !matches!(line_break, b'\r' | b'\n')
    {
        return Err(MediaValidationError::MalformedPdf);
    }

    let mut trimmed_end = bytes.len();
    while trimmed_end > 0 && is_pdf_whitespace(bytes[trimmed_end - 1]) {
        trimmed_end -= 1;
    }
    let trimmed = &bytes[..trimmed_end];
    let Some(before_eof) = trimmed.strip_suffix(b"%%EOF") else {
        return Err(MediaValidationError::MalformedPdf);
    };

    let Some(startxref_pos) = rfind_subslice(before_eof, b"startxref") else {
        return Err(MediaValidationError::MalformedPdf);
    };
    let after_startxref = &before_eof[startxref_pos + b"startxref".len()..];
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

    let body = &before_eof[9..startxref_pos];
    if !has_valid_indirect_object(body) {
        return Err(MediaValidationError::MalformedPdf);
    }

    Ok(())
}
