//! Strict JPEG container framing, SOF dimension bounds, SOS entropy-scan traversal,
//! EOI verification, and two-pass metadata stripping.

use crate::{MediaLimits, MediaValidationError};

pub(crate) const JPEG_MAGIC: &[u8; 3] = &[0xFF, 0xD8, 0xFF];

enum JpegPart<'a> {
    Standalone(&'a [u8]),
    Segment {
        marker: u8,
        raw: &'a [u8],
        payload: &'a [u8],
    },
    EntropyScan(&'a [u8]),
    Eoi(&'a [u8]),
}

fn is_jpeg_sof_marker(marker: u8) -> bool {
    matches!(
        marker,
        0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF
    )
}

fn is_standalone_jpeg_marker(marker: u8) -> bool {
    marker == 0x01 || (0xD0..=0xD7).contains(&marker)
}

fn is_jpeg_exif_metadata_segment(marker: u8, payload: &[u8]) -> bool {
    match marker {
        // APP1: Exif or XMP (standard or extended)
        0xE1 => {
            payload.starts_with(b"Exif\0\0")
                || payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0")
                || payload.starts_with(b"http://ns.adobe.com/xmp/extension/\0")
        }
        // APP13: IPTC / Photoshop IRB
        0xED => true,
        // COM: JPEG comment
        0xFE => true,
        _ => false,
    }
}

fn is_jpeg_all_metadata_segment(marker: u8) -> bool {
    // APP1 (EXIF/XMP), APP2 (ICC), APP13 (IPTC), COM (comments)
    matches!(marker, 0xE1 | 0xE2 | 0xED | 0xFE)
}

fn scan_jpeg_entropy_data(bytes: &[u8], start: usize) -> Result<usize, MediaValidationError> {
    let mut scan_pos = start;
    while let Some(&b) = bytes.get(scan_pos) {
        if b != 0xFF {
            scan_pos += 1;
            continue;
        }
        let ff_start = scan_pos;
        while bytes.get(scan_pos) == Some(&0xFF) {
            scan_pos += 1;
        }
        let &next_marker = bytes
            .get(scan_pos)
            .ok_or(MediaValidationError::MalformedJpeg)?;
        if next_marker == 0x00 || (0xD0..=0xD7).contains(&next_marker) {
            scan_pos += 1;
            continue;
        }
        return Ok(ff_start);
    }
    Err(MediaValidationError::MalformedJpeg)
}

fn scan_jpeg_markers<'a, F>(
    bytes: &'a [u8],
    limits: MediaLimits,
    mut on_part: F,
) -> Result<(u32, u32), MediaValidationError>
where
    F: FnMut(JpegPart<'a>),
{
    limits.check_payload_size(bytes)?;
    if bytes.len() < 4 || !bytes.starts_with(&[0xFF, 0xD8]) {
        return Err(MediaValidationError::MalformedJpeg);
    }

    let mut pos = 2usize;
    let mut dims: Option<(u32, u32)> = None;
    let mut seen_sos = false;

    while let Some(&first_byte) = bytes.get(pos) {
        let marker_start = pos;
        if first_byte != 0xFF {
            return Err(MediaValidationError::MalformedJpeg);
        }
        // Skip consecutive 0xFF fill bytes per ITU-T T.81.
        while bytes.get(pos) == Some(&0xFF) {
            pos += 1;
        }
        let &marker = bytes.get(pos).ok_or(MediaValidationError::MalformedJpeg)?;
        pos += 1;
        if marker == 0x00 || marker == 0xD8 {
            return Err(MediaValidationError::MalformedJpeg);
        }
        // EOI (0xD9): must terminate at exact EOF after SOF (and SOS when required).
        if marker == 0xD9 {
            let sos_ok = seen_sos || !limits.require_jpeg_sos();
            return if pos == bytes.len() && sos_ok {
                if let Some(d) = dims {
                    let eoi = bytes
                        .get(marker_start..pos)
                        .ok_or(MediaValidationError::MalformedJpeg)?;
                    on_part(JpegPart::Eoi(eoi));
                    Ok(d)
                } else {
                    Err(MediaValidationError::MalformedJpeg)
                }
            } else {
                Err(MediaValidationError::MalformedJpeg)
            };
        }
        if is_standalone_jpeg_marker(marker) {
            let standalone = bytes
                .get(marker_start..pos)
                .ok_or(MediaValidationError::MalformedJpeg)?;
            on_part(JpegPart::Standalone(standalone));
            continue;
        }

        let len_end = pos
            .checked_add(2)
            .ok_or(MediaValidationError::MalformedJpeg)?;
        let len_bytes: [u8; 2] = bytes
            .get(pos..len_end)
            .and_then(|s| s.try_into().ok())
            .ok_or(MediaValidationError::MalformedJpeg)?;
        let seg_len = usize::from(u16::from_be_bytes(len_bytes));
        let seg_end = pos
            .checked_add(seg_len)
            .ok_or(MediaValidationError::MalformedJpeg)?;
        if seg_len < 2 || seg_end > bytes.len() {
            return Err(MediaValidationError::MalformedJpeg);
        }

        if is_jpeg_sof_marker(marker) {
            if seg_len < 8 {
                return Err(MediaValidationError::MalformedJpeg);
            }
            let &[h0, h1, w0, w1] = bytes
                .get(pos + 3..pos + 7)
                .and_then(|s| <&[u8; 4]>::try_from(s).ok())
                .ok_or(MediaValidationError::MalformedJpeg)?;
            let height = u32::from(u16::from_be_bytes([h0, h1]));
            let width = u32::from(u16::from_be_bytes([w0, w1]));
            if width == 0 || height == 0 {
                return Err(MediaValidationError::MalformedJpeg);
            }
            limits.check_dimensions(width, height)?;
            dims = Some((width, height));
        }

        if marker == 0xDA {
            if dims.is_none() {
                return Err(MediaValidationError::MalformedJpeg);
            }
            let next_marker_pos = scan_jpeg_entropy_data(bytes, seg_end)?;
            let entropy = bytes
                .get(marker_start..next_marker_pos)
                .ok_or(MediaValidationError::MalformedJpeg)?;
            on_part(JpegPart::EntropyScan(entropy));
            seen_sos = true;
            pos = next_marker_pos;
            continue;
        }

        let raw = bytes
            .get(marker_start..seg_end)
            .ok_or(MediaValidationError::MalformedJpeg)?;
        let payload = bytes
            .get(pos + 2..seg_end)
            .ok_or(MediaValidationError::MalformedJpeg)?;
        on_part(JpegPart::Segment {
            marker,
            raw,
            payload,
        });
        pos = seg_end;
    }

    Err(MediaValidationError::MalformedJpeg)
}

/// Validates strict JPEG framing (`SOI`, bounded `SOF`, `SOS`, `EOI` with no trailing bytes).
pub(crate) fn validate_jpeg_framing(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<(u32, u32), MediaValidationError> {
    scan_jpeg_markers(bytes, limits, |_| ())
}

fn strip_jpeg_with_filter<F>(
    bytes: &[u8],
    limits: MediaLimits,
    should_strip: F,
) -> Result<Vec<u8>, MediaValidationError>
where
    F: Fn(u8, &[u8]) -> bool,
{
    let mut out_len = 2usize;
    scan_jpeg_markers(bytes, limits, |part| match part {
        JpegPart::Standalone(raw) | JpegPart::EntropyScan(raw) | JpegPart::Eoi(raw) => {
            out_len += raw.len();
        }
        JpegPart::Segment {
            marker,
            raw,
            payload,
        } if !should_strip(marker, payload) => {
            out_len += raw.len();
        }
        JpegPart::Segment { .. } => {}
    })?;

    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(bytes.get(..2).ok_or(MediaValidationError::MalformedJpeg)?);
    scan_jpeg_markers(bytes, limits, |part| match part {
        JpegPart::Standalone(raw) | JpegPart::EntropyScan(raw) | JpegPart::Eoi(raw) => {
            out.extend_from_slice(raw);
        }
        JpegPart::Segment {
            marker,
            raw,
            payload,
        } if !should_strip(marker, payload) => {
            out.extend_from_slice(raw);
        }
        JpegPart::Segment { .. } => {}
    })?;
    Ok(out)
}

/// Checks whether a strictly framed JPEG contains EXIF/XMP (`APP1`), IPTC (`APP13`), or `COM`.
pub fn has_jpeg_exif_metadata(bytes: &[u8]) -> Result<bool, MediaValidationError> {
    has_jpeg_exif_metadata_with_limits(bytes, MediaLimits::default())
}

/// Like [`has_jpeg_exif_metadata`], enforcing explicit [`MediaLimits`] before scanning.
pub fn has_jpeg_exif_metadata_with_limits(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<bool, MediaValidationError> {
    let mut has_metadata = false;
    scan_jpeg_markers(bytes, limits, |part| {
        if let JpegPart::Segment {
            marker, payload, ..
        } = part
            && is_jpeg_exif_metadata_segment(marker, payload)
        {
            has_metadata = true;
        }
    })?;
    Ok(has_metadata)
}

/// Strips EXIF/XMP (`APP1`), IPTC (`APP13`), and `COM` segments from a strictly framed JPEG.
///
/// Validates framing (`SOI`, `SOF`, `SOS`, `EOI`, dimension bounds) in a zero-allocation first
/// pass before allocating the exact output capacity in the second pass.
pub fn strip_jpeg_exif_metadata(bytes: &[u8]) -> Result<Vec<u8>, MediaValidationError> {
    strip_jpeg_exif_metadata_with_limits(bytes, MediaLimits::default())
}

/// Like [`strip_jpeg_exif_metadata`], enforcing explicit [`MediaLimits`] before scanning or allocating.
pub fn strip_jpeg_exif_metadata_with_limits(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<Vec<u8>, MediaValidationError> {
    strip_jpeg_with_filter(bytes, limits, is_jpeg_exif_metadata_segment)
}

/// Strips all metadata segments (`APP1`, `APP2`, `APP13`, `COM`) from a strictly framed JPEG.
pub(crate) fn strip_jpeg_metadata(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<Vec<u8>, MediaValidationError> {
    strip_jpeg_with_filter(bytes, limits, |marker, _| {
        is_jpeg_all_metadata_segment(marker)
    })
}
