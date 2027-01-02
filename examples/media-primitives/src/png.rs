//! Strict PNG container framing, IEEE 802.3 CRC-32 verification, dimension bounds,
//! and metadata chunk stripping (`eXIf`, `tEXt`, `zTXt`, `iTXt`, `iCCP`).

use crate::{MediaLimits, MediaValidationError};

pub use checksum_primitives::crc32_ieee;

pub(crate) const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

fn is_png_metadata_chunk(chunk_type: &[u8]) -> bool {
    matches!(chunk_type, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"iCCP")
}

fn scan_png_chunks<'a, F>(
    bytes: &'a [u8],
    limits: MediaLimits,
    mut on_chunk: F,
) -> Result<(u32, u32), MediaValidationError>
where
    F: FnMut(&'a [u8], &'a [u8]),
{
    limits.check_payload_size(bytes)?;
    if !bytes.starts_with(PNG_MAGIC) {
        return Err(MediaValidationError::MalformedPng);
    }

    let mut pos = PNG_MAGIC.len();
    let mut dims: Option<(u32, u32)> = None;

    while pos < bytes.len() {
        let header_end = pos
            .checked_add(8)
            .ok_or(MediaValidationError::MalformedPng)?;
        let header = bytes
            .get(pos..header_end)
            .ok_or(MediaValidationError::MalformedPng)?;
        let (len_bytes, chunk_type) = header
            .split_at_checked(4)
            .ok_or(MediaValidationError::MalformedPng)?;
        let raw_len = u32::from_be_bytes(
            <[u8; 4]>::try_from(len_bytes).map_err(|_| MediaValidationError::MalformedPng)?,
        );
        if raw_len > i32::MAX as u32 {
            return Err(MediaValidationError::MalformedPng);
        }
        let data_len = usize::try_from(raw_len).map_err(|_| MediaValidationError::MalformedPng)?;
        if !chunk_type.iter().all(u8::is_ascii_alphabetic) {
            return Err(MediaValidationError::MalformedPng);
        }

        let data_end = header_end
            .checked_add(data_len)
            .ok_or(MediaValidationError::MalformedPng)?;
        let chunk_end = data_end
            .checked_add(4)
            .ok_or(MediaValidationError::MalformedPng)?;
        let data = bytes
            .get(header_end..data_end)
            .ok_or(MediaValidationError::MalformedPng)?;
        let crc_bytes: [u8; 4] = bytes
            .get(data_end..chunk_end)
            .and_then(|s| s.try_into().ok())
            .ok_or(MediaValidationError::MalformedPng)?;
        let crc_input = bytes
            .get(pos + 4..data_end)
            .ok_or(MediaValidationError::MalformedPng)?;
        let raw_chunk = bytes
            .get(pos..chunk_end)
            .ok_or(MediaValidationError::MalformedPng)?;

        let expected_crc = crc32_ieee(crc_input);
        let provided_crc = u32::from_be_bytes(crc_bytes);
        if expected_crc != provided_crc {
            return Err(MediaValidationError::MalformedPng);
        }

        if dims.is_none() {
            if chunk_type != b"IHDR" || data_len != 13 {
                return Err(MediaValidationError::MalformedPng);
            }
            let &[w0, w1, w2, w3, h0, h1, h2, h3, ..] = data else {
                return Err(MediaValidationError::MalformedPng);
            };
            let width = u32::from_be_bytes([w0, w1, w2, w3]);
            let height = u32::from_be_bytes([h0, h1, h2, h3]);
            if width == 0 || height == 0 {
                return Err(MediaValidationError::MalformedPng);
            }
            limits.check_dimensions(width, height)?;
            dims = Some((width, height));
            on_chunk(chunk_type, raw_chunk);
        } else if chunk_type == b"IHDR" {
            return Err(MediaValidationError::MalformedPng);
        } else if chunk_type == b"IEND" {
            if data_len != 0 || chunk_end != bytes.len() {
                return Err(MediaValidationError::MalformedPng);
            }
            on_chunk(chunk_type, raw_chunk);
            return dims.ok_or(MediaValidationError::MalformedPng);
        } else {
            on_chunk(chunk_type, raw_chunk);
        }

        pos = chunk_end;
    }

    Err(MediaValidationError::MalformedPng)
}

/// Validates PNG framing, chunk CRCs, `IHDR` dimensions against `limits`, and `IEND` termination.
pub(crate) fn validate_png_framing(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<(u32, u32), MediaValidationError> {
    scan_png_chunks(bytes, limits, |_, _| ())
}

/// Strips PNG metadata chunks (`eXIf`, `tEXt`, `zTXt`, `iTXt`, `iCCP`) after strictly validating
/// container framing, chunk CRCs, `IHDR` dimensions, and `IEND` termination.
pub(crate) fn strip_png_metadata(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<Vec<u8>, MediaValidationError> {
    let mut out_len = PNG_MAGIC.len();
    scan_png_chunks(bytes, limits, |chunk_type, raw_chunk| {
        if !is_png_metadata_chunk(chunk_type) {
            out_len += raw_chunk.len();
        }
    })?;

    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(PNG_MAGIC);
    scan_png_chunks(bytes, limits, |chunk_type, raw_chunk| {
        if !is_png_metadata_chunk(chunk_type) {
            out.extend_from_slice(raw_chunk);
        }
    })?;
    Ok(out)
}
