//! فحص تأطير صور JPEG وكشف وتجريد مقاطع البيانات الوصفية (`EXIF`/`XMP`/`IPTC`/`COM`).

use super::{InjectionError, MAX_IMAGE_DIMENSION, MAX_IMAGE_PIXELS};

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

fn scan_jpeg_markers<'a, F>(
    bytes: &'a [u8],
    max_pixels: u64,
    mut on_part: F,
) -> Result<(), InjectionError>
where
    F: FnMut(JpegPart<'a>),
{
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(InjectionError::MalformedJpeg);
    }

    let mut pos = 2usize;
    let mut seen_sof = false;
    while pos < bytes.len() {
        let marker_start = pos;
        if bytes[pos] != 0xFF {
            return Err(InjectionError::MalformedJpeg);
        }
        // تجاوز بايتات الحشو 0xFF المتتالية وفق ITU-T T.81
        while pos < bytes.len() && bytes[pos] == 0xFF {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let marker = bytes[pos];
        pos += 1;
        if marker == 0x00 || marker == 0xD8 {
            return Err(InjectionError::MalformedJpeg);
        }
        // EOI (0xD9): نهاية صورة JPEG
        if marker == 0xD9 {
            return if pos == bytes.len() && seen_sof {
                on_part(JpegPart::Eoi(&bytes[marker_start..pos]));
                Ok(())
            } else {
                Err(InjectionError::MalformedJpeg)
            };
        }
        // علامات مستقلة بدون حقل طول (TEM 0x01 و RST0..RST7 0xD0..=0xD7)
        if is_standalone_jpeg_marker(marker) {
            on_part(JpegPart::Standalone(&bytes[marker_start..pos]));
            continue;
        }
        let len_end = pos.checked_add(2).ok_or(InjectionError::MalformedJpeg)?;
        if len_end > bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let seg_len = usize::from(u16::from_be_bytes([bytes[pos], bytes[pos + 1]]));
        let seg_end = pos
            .checked_add(seg_len)
            .ok_or(InjectionError::MalformedJpeg)?;
        if seg_len < 2 || seg_end > bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        if is_jpeg_sof_marker(marker) {
            if seg_len < 8 {
                return Err(InjectionError::MalformedJpeg);
            }
            let height = u32::from(u16::from_be_bytes([bytes[pos + 3], bytes[pos + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[pos + 5], bytes[pos + 6]]));
            if width == 0 || height == 0 {
                return Err(InjectionError::MalformedJpeg);
            }
            let total_pixels = u64::from(width)
                .checked_mul(u64::from(height))
                .ok_or(InjectionError::ImageDimensionsExceeded)?;
            let pixel_limit = max_pixels.min(MAX_IMAGE_PIXELS);
            if width > MAX_IMAGE_DIMENSION
                || height > MAX_IMAGE_DIMENSION
                || total_pixels > pixel_limit
            {
                return Err(InjectionError::ImageDimensionsExceeded);
            }
            seen_sof = true;
        }
        if marker == 0xDA {
            if !seen_sof {
                return Err(InjectionError::MalformedJpeg);
            }
            let next_marker_pos = scan_jpeg_entropy_data(bytes, seg_end)?;
            on_part(JpegPart::EntropyScan(&bytes[marker_start..next_marker_pos]));
            pos = next_marker_pos;
            continue;
        }
        on_part(JpegPart::Segment {
            marker,
            raw: &bytes[marker_start..seg_end],
            payload: &bytes[pos + 2..seg_end],
        });
        pos = seg_end;
    }

    Err(InjectionError::MalformedJpeg)
}

pub(super) fn validate_jpeg_framing(bytes: &[u8], max_pixels: u64) -> Result<(), InjectionError> {
    scan_jpeg_markers(bytes, max_pixels, |_| ())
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

fn is_jpeg_metadata_segment(marker: u8, payload: &[u8]) -> bool {
    match marker {
        // APP1: Exif أو XMP (قياسي أو ممتد)
        0xE1 => {
            payload.starts_with(b"Exif\0\0")
                || payload.starts_with(b"http://ns.adobe.com/xap/1.0/\0")
                || payload.starts_with(b"http://ns.adobe.com/xmp/extension/\0")
        }
        // APP13: IPTC / Photoshop IRB
        0xED => true,
        // COM: تعليق JPEG
        0xFE => true,
        _ => false,
    }
}

fn scan_jpeg_entropy_data(bytes: &[u8], start: usize) -> Result<usize, InjectionError> {
    let mut scan_pos = start;
    while scan_pos < bytes.len() {
        if bytes[scan_pos] != 0xFF {
            scan_pos += 1;
            continue;
        }
        let ff_start = scan_pos;
        while scan_pos < bytes.len() && bytes[scan_pos] == 0xFF {
            scan_pos += 1;
        }
        if scan_pos >= bytes.len() {
            return Err(InjectionError::MalformedJpeg);
        }
        let next_marker = bytes[scan_pos];
        if next_marker == 0x00 || (0xD0..=0xD7).contains(&next_marker) {
            scan_pos += 1;
            continue;
        }
        return Ok(ff_start);
    }
    Err(InjectionError::MalformedJpeg)
}

/// يتحقق مما إذا كانت صورة JPEG تحتوي على مقاطع بيانات وصفية (`Exif`/`XMP` في `APP1`،
/// أو `IPTC` في `APP13`، أو تعليقات `COM`).
pub fn has_jpeg_exif_metadata(bytes: &[u8]) -> Result<bool, InjectionError> {
    let mut has_metadata = false;
    scan_jpeg_markers(bytes, MAX_IMAGE_PIXELS, |part| {
        if let JpegPart::Segment {
            marker, payload, ..
        } = part
            && is_jpeg_metadata_segment(marker, payload)
        {
            has_metadata = true;
        }
    })?;
    Ok(has_metadata)
}

/// يجرّد مقاطع البيانات الوصفية (`Exif`/`XMP` في `APP1`، `IPTC` في `APP13`، وتعليقات `COM`)
/// من صورة JPEG عبر تمريرتين: تمريرة أولى للتحقق الصارم وحساب الطول النهائي دون أي حجز ذاكرة،
/// وتمريرة ثانية تحجز السعة الدقيقة مرة واحدة فقط للمدخلات الصالحة.
pub fn strip_jpeg_exif_metadata(bytes: &[u8]) -> Result<Vec<u8>, InjectionError> {
    let mut out_len = 2usize;
    scan_jpeg_markers(bytes, MAX_IMAGE_PIXELS, |part| match part {
        JpegPart::Standalone(raw) | JpegPart::EntropyScan(raw) | JpegPart::Eoi(raw) => {
            out_len += raw.len();
        }
        JpegPart::Segment {
            marker,
            raw,
            payload,
        } if !is_jpeg_metadata_segment(marker, payload) => {
            out_len += raw.len();
        }
        JpegPart::Segment { .. } => {}
    })?;

    let mut out = Vec::with_capacity(out_len);
    out.extend_from_slice(&bytes[..2]);
    scan_jpeg_markers(bytes, MAX_IMAGE_PIXELS, |part| match part {
        JpegPart::Standalone(raw) | JpegPart::EntropyScan(raw) | JpegPart::Eoi(raw) => {
            out.extend_from_slice(raw);
        }
        JpegPart::Segment {
            marker,
            raw,
            payload,
        } if !is_jpeg_metadata_segment(marker, payload) => {
            out.extend_from_slice(raw);
        }
        JpegPart::Segment { .. } => {}
    })?;
    Ok(out)
}
