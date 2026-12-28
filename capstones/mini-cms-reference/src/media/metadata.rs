//! Pure-Rust metadata strippers for JPEG, PNG, and WebP containers.

use std::borrow::Cow;

use crate::error::CmsError;
use crate::media::AllowedImageMime;

/// Strips EXIF / text / ICC metadata segments from JPEG (`APP1`/`APP2`/`APP13`/`COM`),
/// PNG (`eXIf`/`tEXt`/`zTXt`/`iTXt`/`iCCP`), and WebP (`EXIF`/`XMP `/`ICCP` + `VP8X` flags).
pub fn strip_image_metadata(mime: AllowedImageMime, bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    match mime {
        AllowedImageMime::Jpeg => strip_jpeg_metadata(bytes),
        AllowedImageMime::Png => strip_png_metadata(bytes),
        AllowedImageMime::Webp => strip_webp_metadata(bytes),
    }
}

fn strip_jpeg_metadata(bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
            "malformed JPEG header",
        )));
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[0..2]); // SOI
    let mut i = 2;
    while i < bytes.len() {
        if bytes[i] != 0xFF {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let mut marker_idx = i + 1;
        while marker_idx < bytes.len() && bytes[marker_idx] == 0xFF {
            marker_idx += 1;
        }
        if marker_idx >= bytes.len() {
            break;
        }
        let marker = bytes[marker_idx];
        if marker == 0xD9 {
            out.push(0xFF);
            out.push(0xD9);
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.push(0xFF);
            out.push(marker);
            i = marker_idx + 1;
            continue;
        }
        if marker == 0xDA {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        if marker_idx + 2 >= bytes.len() {
            return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "truncated JPEG segment",
            )));
        }
        let seg_len = u16::from_be_bytes([bytes[marker_idx + 1], bytes[marker_idx + 2]]) as usize;
        if seg_len < 2 || marker_idx + 1 + seg_len > bytes.len() {
            return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "invalid JPEG segment length",
            )));
        }
        let seg_end = marker_idx + 1 + seg_len;
        let is_metadata = matches!(marker, 0xE1 | 0xE2 | 0xED | 0xFE);
        if !is_metadata {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&bytes[marker_idx + 1..seg_end]);
        }
        i = seg_end;
    }
    Ok(out)
}

fn strip_png_metadata(bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 8 || &bytes[0..8] != PNG_SIG {
        return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
            "malformed PNG signature",
        )));
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut i = 8;
    let mut chunk_index = 0usize;
    let mut seen_iend = false;
    while i < bytes.len() {
        if bytes.len() - i < 12 {
            return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "truncated PNG chunk header",
            )));
        }
        let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        let chunk_type = &bytes[i + 4..i + 8];
        let chunk_total = 12usize
            .checked_add(len)
            .ok_or(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "PNG chunk overflow",
            )))?;
        if i + chunk_total > bytes.len() {
            return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "truncated PNG chunk",
            )));
        }
        if chunk_index == 0 && (chunk_type != b"IHDR" || len != 13) {
            return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "PNG must begin with a valid 13-byte IHDR chunk",
            )));
        }
        let is_metadata = matches!(chunk_type, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt" | b"iCCP");
        if !is_metadata {
            out.extend_from_slice(&bytes[i..i + chunk_total]);
        }
        i += chunk_total;
        chunk_index += 1;
        if chunk_type == b"IEND" {
            seen_iend = true;
            break;
        }
    }
    if chunk_index == 0 || !seen_iend {
        return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
            "PNG missing required IHDR or IEND chunk",
        )));
    }
    Ok(out)
}

/// Pure-Rust WebP RIFF metadata stripper: removes `EXIF`, `XMP `, and `ICCP` chunks,
/// clears the corresponding `VP8X` header bits (`ICCP=0x20`, `EXIF=0x08`, `XMP=0x04`),
/// rewrites the RIFF payload size, and rejects malformed/truncated containers.
pub fn strip_webp_metadata(bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    const VP8X_METADATA_MASK: u8 = 0x20 | 0x08 | 0x04;
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
            "malformed WebP RIFF header",
        )));
    }
    let declared_riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if declared_riff_size < 4 {
        return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
            "invalid WebP RIFF payload size",
        )));
    }
    let expected_total =
        8usize
            .checked_add(declared_riff_size)
            .ok_or(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "WebP RIFF size overflow",
            )))?;
    if expected_total != bytes.len() {
        return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
            "WebP RIFF size does not match payload length",
        )));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[0..12]);

    let mut offset = 12usize;
    let mut kept_chunks = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 8 {
            return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "truncated WebP chunk header",
            )));
        }
        let fourcc = &bytes[offset..offset + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let padded_size =
            chunk_size
                .checked_add(chunk_size & 1)
                .ok_or(CmsError::UnsupportedMediaType(Cow::Borrowed(
                    "WebP chunk size overflow",
                )))?;
        let chunk_end = offset
            .checked_add(8)
            .and_then(|v| v.checked_add(padded_size))
            .ok_or(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "WebP chunk offset overflow",
            )))?;
        if chunk_end > bytes.len() {
            return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                "truncated WebP chunk payload",
            )));
        }

        let is_metadata = matches!(fourcc, b"EXIF" | b"XMP " | b"ICCP");
        if !is_metadata {
            if fourcc == b"VP8X" {
                if chunk_size < 10 {
                    return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
                        "malformed WebP VP8X chunk",
                    )));
                }
                let start_idx = out.len();
                out.extend_from_slice(&bytes[offset..chunk_end]);
                out[start_idx + 8] &= !VP8X_METADATA_MASK;
            } else {
                out.extend_from_slice(&bytes[offset..chunk_end]);
            }
            kept_chunks += 1;
        }
        offset = chunk_end;
    }

    if kept_chunks == 0 {
        return Err(CmsError::UnsupportedMediaType(Cow::Borrowed(
            "WebP container has no image bitstream chunks",
        )));
    }

    let new_riff_size = u32::try_from(out.len() - 8).map_err(|_| {
        CmsError::UnsupportedMediaType(Cow::Borrowed("WebP output exceeds RIFF u32 limit"))
    })?;
    out[4..8].copy_from_slice(&new_riff_size.to_le_bytes());
    Ok(out)
}
