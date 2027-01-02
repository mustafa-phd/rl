//! Strict WebP RIFF container framing, `VP8`/`VP8L`/`VP8X` dimension bounds,
//! and metadata stripping (`EXIF`, `XMP `, `ICCP` + `VP8X` flag clearing).

use crate::{MediaLimits, MediaValidationError};

const VP8X_METADATA_MASK: u8 = 0x20 | 0x08 | 0x04;

fn is_webp_metadata_chunk(fourcc: &[u8]) -> bool {
    matches!(fourcc, b"EXIF" | b"XMP " | b"ICCP")
}

fn parse_vp8x_dimensions(payload: &[u8]) -> Result<(u32, u32), MediaValidationError> {
    let &[_, _, _, _, w0, w1, w2, h0, h1, h2, ..] = payload else {
        return Err(MediaValidationError::MalformedWebp);
    };
    let width = 1 + (u32::from(w0) | (u32::from(w1) << 8) | (u32::from(w2) << 16));
    let height = 1 + (u32::from(h0) | (u32::from(h1) << 8) | (u32::from(h2) << 16));
    Ok((width, height))
}

fn parse_vp8_dimensions(payload: &[u8]) -> Result<(u32, u32), MediaValidationError> {
    let &[b0, _, _, s0, s1, s2, w0, w1, h0, h1, ..] = payload else {
        return Err(MediaValidationError::MalformedWebp);
    };
    // Bit 0 of the 3-byte frame tag must be 0 for a key frame; start code is 0x9D 0x01 0x2A.
    if (b0 & 1) != 0 || [s0, s1, s2] != [0x9D, 0x01, 0x2A] {
        return Err(MediaValidationError::MalformedWebp);
    }
    let width = u32::from(u16::from_le_bytes([w0, w1]) & 0x3FFF);
    let height = u32::from(u16::from_le_bytes([h0, h1]) & 0x3FFF);
    if width == 0 || height == 0 {
        return Err(MediaValidationError::MalformedWebp);
    }
    Ok((width, height))
}

fn parse_vp8l_dimensions(payload: &[u8]) -> Result<(u32, u32), MediaValidationError> {
    let &[0x2F, b1, b2, b3, b4, ..] = payload else {
        return Err(MediaValidationError::MalformedWebp);
    };
    let bits = u32::from_le_bytes([b1, b2, b3, b4]);
    // Top 3 bits are the VP8L version number and must be 0.
    if (bits >> 29) != 0 {
        return Err(MediaValidationError::MalformedWebp);
    }
    let width = (bits & 0x3FFF) + 1;
    let height = ((bits >> 14) & 0x3FFF) + 1;
    Ok((width, height))
}

fn scan_webp_chunks<'a, F>(
    bytes: &'a [u8],
    limits: MediaLimits,
    mut on_chunk: F,
) -> Result<(u32, u32), MediaValidationError>
where
    F: FnMut(&'a [u8], &'a [u8]),
{
    limits.check_payload_size(bytes)?;
    let &[
        b'R',
        b'I',
        b'F',
        b'F',
        s0,
        s1,
        s2,
        s3,
        b'W',
        b'E',
        b'B',
        b'P',
        ..,
    ] = bytes
    else {
        return Err(MediaValidationError::MalformedWebp);
    };
    let declared_riff_size = usize::try_from(u32::from_le_bytes([s0, s1, s2, s3]))
        .map_err(|_| MediaValidationError::MalformedWebp)?;
    if declared_riff_size < 4 {
        return Err(MediaValidationError::MalformedWebp);
    }
    let expected_total = 8usize
        .checked_add(declared_riff_size)
        .ok_or(MediaValidationError::MalformedWebp)?;
    if expected_total != bytes.len() {
        return Err(MediaValidationError::MalformedWebp);
    }

    let mut offset = 12usize;
    let mut dims: Option<(u32, u32)> = None;
    let mut seen_bitstream = false;

    while offset < bytes.len() {
        let header_end = offset
            .checked_add(8)
            .ok_or(MediaValidationError::MalformedWebp)?;
        let (fourcc, size_slice) = bytes
            .get(offset..header_end)
            .and_then(|h| h.split_at_checked(4))
            .ok_or(MediaValidationError::MalformedWebp)?;
        let size_bytes: [u8; 4] = size_slice
            .try_into()
            .map_err(|_| MediaValidationError::MalformedWebp)?;
        let chunk_size = usize::try_from(u32::from_le_bytes(size_bytes))
            .map_err(|_| MediaValidationError::MalformedWebp)?;
        let padded_size = chunk_size
            .checked_add(chunk_size & 1)
            .ok_or(MediaValidationError::MalformedWebp)?;
        let payload_end = header_end
            .checked_add(chunk_size)
            .ok_or(MediaValidationError::MalformedWebp)?;
        let chunk_end = header_end
            .checked_add(padded_size)
            .ok_or(MediaValidationError::MalformedWebp)?;
        let payload = bytes
            .get(header_end..payload_end)
            .ok_or(MediaValidationError::MalformedWebp)?;
        let raw_chunk = bytes
            .get(offset..chunk_end)
            .ok_or(MediaValidationError::MalformedWebp)?;

        let chunk_dims = match fourcc {
            b"VP8X" => Some(parse_vp8x_dimensions(payload)?),
            b"VP8 " => {
                seen_bitstream = true;
                Some(parse_vp8_dimensions(payload)?)
            }
            b"VP8L" => {
                seen_bitstream = true;
                Some(parse_vp8l_dimensions(payload)?)
            }
            _ => None,
        };
        if let Some((w, h)) = chunk_dims {
            limits.check_dimensions(w, h)?;
            if dims.is_none() {
                dims = Some((w, h));
            }
        }

        on_chunk(fourcc, raw_chunk);
        offset = chunk_end;
    }

    if !seen_bitstream {
        return Err(MediaValidationError::MalformedWebp);
    }
    dims.ok_or(MediaValidationError::MalformedWebp)
}

/// Validates WebP RIFF framing and `VP8`/`VP8L`/`VP8X` dimension bounds against `limits`.
pub(crate) fn validate_webp_framing(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<(u32, u32), MediaValidationError> {
    scan_webp_chunks(bytes, limits, |_, _| ())
}

/// Strips `EXIF`, `XMP `, and `ICCP` chunks from a strictly framed WebP container, clears the
/// corresponding `VP8X` metadata bits (`0x20 | 0x08 | 0x04`), and rewrites the RIFF size.
pub fn strip_webp_metadata(bytes: &[u8]) -> Result<Vec<u8>, MediaValidationError> {
    strip_webp_metadata_with_limits(bytes, MediaLimits::default())
}

/// Like [`strip_webp_metadata`], enforcing explicit [`MediaLimits`] before scanning or allocating.
pub fn strip_webp_metadata_with_limits(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<Vec<u8>, MediaValidationError> {
    let mut out_len = 12usize;
    scan_webp_chunks(bytes, limits, |fourcc, raw_chunk| {
        if !is_webp_metadata_chunk(fourcc) {
            out_len += raw_chunk.len();
        }
    })?;

    let new_riff_size = u32::try_from(out_len.saturating_sub(8))
        .map_err(|_| MediaValidationError::MalformedWebp)?;

    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(
        bytes
            .get(0..12)
            .ok_or(MediaValidationError::MalformedWebp)?,
    );
    scan_webp_chunks(bytes, limits, |fourcc, raw_chunk| {
        if !is_webp_metadata_chunk(fourcc) {
            let start_idx = out.len();
            out.extend_from_slice(raw_chunk);
            if fourcc == b"VP8X"
                && let Some(flags) = out.get_mut(start_idx + 8)
            {
                *flags &= !VP8X_METADATA_MASK;
            }
        }
    })?;
    out.get_mut(4..8)
        .ok_or(MediaValidationError::MalformedWebp)?
        .copy_from_slice(&new_riff_size.to_le_bytes());
    Ok(out)
}
