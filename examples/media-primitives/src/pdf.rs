//! Zero-allocation PDF container framing validation (`%PDF-1.x`/`%PDF-2.x`,
//! structural object markers, `startxref`, and `%%EOF` trailer).

use crate::{MediaLimits, MediaValidationError};

pub(crate) const PDF_MAGIC: &[u8; 5] = b"%PDF-";

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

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

/// Validates minimal PDF framing in a zero-allocation pass:
/// 1. Enforces `limits.check_payload_size(bytes)`.
/// 2. Checks the `%PDF-X.Y` version header (`1.0`–`1.7` or `2.0`–`2.9`) followed by CR/LF.
/// 3. Requires a trailing `%%EOF` marker (allowing trailing ASCII whitespace only).
/// 4. Requires a `startxref` marker followed by a decimal offset before `%%EOF`.
/// 5. Requires structural body object markers (`obj` and `endobj`) before `startxref`.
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
    if !contains_subslice(body, b"obj") || !contains_subslice(body, b"endobj") {
        return Err(MediaValidationError::MalformedPdf);
    }

    Ok(())
}
