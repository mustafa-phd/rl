//! دفاعات الحقن، Path Traversal / Zip Slip، XSS، ورفع الملفات الآمن (الدرس 6.4).
//!
//! يضمّ هذا النموذج:
//! - [`SortColumn`] / [`SortDirection`] / [`OrderByClause`]: قوائم سماح `enum` لمعرّفات SQL `ORDER BY`.
//! - [`safe_join_relative_path`]: دمج مسارات آمن يرفض `..` و Null Bytes والمسارات المطلقة و Zip Slip.
//! - [`escape_html`]: ترميز HTML السياقي ضد XSS.
//! - [`validate_image_upload`]: التحقق من Magic Bytes للصور (PNG/JPEG) ورفض ملفات SVG/HTML المتنكّرة.
//! - [`has_jpeg_exif_metadata`] و [`strip_jpeg_exif_metadata`]: كشف وتجريد مقاطع EXIF/GPS من صور JPEG.

use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// أخطاء الحقن والمسارات ورفع الملفات.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum InjectionError {
    #[error("unknown or disallowed SQL sort column")]
    DisallowedSortColumn,
    #[error("unknown or disallowed SQL sort direction")]
    DisallowedSortDirection,
    #[error("unsafe path: traversal, absolute path, or control bytes detected")]
    UnsafePath,
    #[error("uploaded file is empty or exceeds maximum allowed size")]
    InvalidUploadSize,
    #[error("uploaded file contains disallowed markup or polyglot signature")]
    PolyglotRejected,
    #[error("uploaded file magic bytes do not match an allowed image format")]
    UnsupportedImageFormat,
    #[error("uploaded image dimensions exceed maximum allowed pixel budget (Pixel Flood)")]
    ImageDimensionsExceeded,
    #[error("malformed JPEG stream")]
    MalformedJpeg,
}

/// قائمة سماح مغلقة لأعمدة الفرز المسموح بها في `ORDER BY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortColumn {
    CreatedAt,
    UpdatedAt,
    Email,
    InvoiceTotal,
}

impl SortColumn {
    /// يحوّل مدخل المستخدم النصي إلى عمود مسموح أو يرفضه.
    pub fn parse(input: &str) -> Result<Self, InjectionError> {
        match input {
            "created_at" => Ok(Self::CreatedAt),
            "updated_at" => Ok(Self::UpdatedAt),
            "email" => Ok(Self::Email),
            "invoice_total" => Ok(Self::InvoiceTotal),
            _ => Err(InjectionError::DisallowedSortColumn),
        }
    }

    /// المعرّف الثابت الآمن للدمج في عبارة `ORDER BY`.
    pub const fn as_sql_identifier(self) -> &'static str {
        match self {
            Self::CreatedAt => "created_at",
            Self::UpdatedAt => "updated_at",
            Self::Email => "email",
            Self::InvoiceTotal => "invoice_total",
        }
    }
}

/// اتجاه الفرز المسموح به في SQL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortDirection {
    Asc,
    Desc,
}

impl SortDirection {
    pub fn parse(input: &str) -> Result<Self, InjectionError> {
        if input.eq_ignore_ascii_case("asc") {
            Ok(Self::Asc)
        } else if input.eq_ignore_ascii_case("desc") {
            Ok(Self::Desc)
        } else {
            Err(InjectionError::DisallowedSortDirection)
        }
    }

    pub const fn as_sql(self) -> &'static str {
        match self {
            Self::Asc => "ASC",
            Self::Desc => "DESC",
        }
    }
}

/// عبارة `ORDER BY` مبنية حصريًا من قوائم سماح `enum`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderByClause {
    pub column: SortColumn,
    pub direction: SortDirection,
}

impl OrderByClause {
    pub fn parse(column: &str, direction: &str) -> Result<Self, InjectionError> {
        Ok(Self {
            column: SortColumn::parse(column)?,
            direction: SortDirection::parse(direction)?,
        })
    }

    /// يعيد جملة `ORDER BY <col> <dir>` كمرجع ثابت (`&'static str`) بصفر تخصيص كومة
    /// وقابلة للتقييم وقت الترجمة (`const fn`) وآمنة تمامًا من حقن SQL.
    pub const fn to_sql(self) -> &'static str {
        match (self.column, self.direction) {
            (SortColumn::CreatedAt, SortDirection::Asc) => "ORDER BY created_at ASC",
            (SortColumn::CreatedAt, SortDirection::Desc) => "ORDER BY created_at DESC",
            (SortColumn::UpdatedAt, SortDirection::Asc) => "ORDER BY updated_at ASC",
            (SortColumn::UpdatedAt, SortDirection::Desc) => "ORDER BY updated_at DESC",
            (SortColumn::Email, SortDirection::Asc) => "ORDER BY email ASC",
            (SortColumn::Email, SortDirection::Desc) => "ORDER BY email DESC",
            (SortColumn::InvoiceTotal, SortDirection::Asc) => "ORDER BY invoice_total ASC",
            (SortColumn::InvoiceTotal, SortDirection::Desc) => "ORDER BY invoice_total DESC",
        }
    }
}

/// يدمج مسارًا نسبيًا غير موثوق داخل `base_root` مع منع Path Traversal و Zip Slip.
///
/// يرفض:
/// - المسارات الفارغة أو التي تحتوي على بايت صفري `\0` أو شرطة مائلة عكسية `\`
/// - المسارات المطلقة (`/etc/passwd`) أو بادئات الأقراص (`C:\...`)
/// - أي مكوّن `..` يحاول الهروب من `base_root`.
///
/// # تحذير أمني مهم (حدود التطبيع المعجمي فقط)
/// هذا الفحص يجري **تطبيعًا معجميًا (Lexical Normalization)** للسلسلة فقط ولا يتواصل مع نظام
/// الملفات؛ لذلك فهو **لا** يمنع وحده:
/// - **الروابط الرمزية على القرص (On-Disk Symlinks):** رابط رمزي داخل `base_root` يشير إلى خارجها.
/// - **سباقات TOCTOU** بين فحص المسار وفتح الملف (`check-then-open`). في الإنتاج يجب فتح الملف
///   بمقبض دليل مقفول عبر `openat2(RESOLVE_BENEATH)` على Linux أو حزمة `cap-std`.
/// - **أسماء الأجهزة المحجوزة في Windows** (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
pub fn safe_join_relative_path(
    base_root: &Path,
    untrusted_rel: &str,
) -> Result<PathBuf, InjectionError> {
    if untrusted_rel.is_empty()
        || untrusted_rel.chars().any(char::is_control)
        || untrusted_rel.contains('\\')
        || untrusted_rel.starts_with('/')
    {
        return Err(InjectionError::UnsafePath);
    }

    let mut clean_rel = PathBuf::new();
    for comp in Path::new(untrusted_rel).components() {
        match comp {
            Component::Normal(part) => {
                // رفض صيغ بادئات Windows مثل "C:" حتى على Linux
                let part_str = part.to_string_lossy();
                if part_str.contains(':') {
                    return Err(InjectionError::UnsafePath);
                }
                clean_rel.push(part);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(InjectionError::UnsafePath);
            }
        }
    }

    if clean_rel.as_os_str().is_empty() {
        return Err(InjectionError::UnsafePath);
    }

    let joined = base_root.join(&clean_rel);
    if !joined.starts_with(base_root) {
        return Err(InjectionError::UnsafePath);
    }
    Ok(joined)
}

/// ترميز HTML سياقي صفري التخصيص على المدخلات النظيفة يمنع حقن الوسوم والخصائص (`XSS`).
pub fn escape_html<'a>(input: &'a str) -> Cow<'a, str> {
    let bytes = input.as_bytes();
    let Some(first) = bytes
        .iter()
        .position(|&b| matches!(b, b'&' | b'<' | b'>' | b'"' | b'\''))
    else {
        return Cow::Borrowed(input);
    };

    let mut out = String::with_capacity(input.len() + 8);
    out.push_str(&input[..first]);
    let mut last = first;
    for (i, &b) in bytes.iter().enumerate().skip(first) {
        let escaped = match b {
            b'&' => "&amp;",
            b'<' => "&lt;",
            b'>' => "&gt;",
            b'"' => "&quot;",
            b'\'' => "&#x27;",
            _ => continue,
        };
        if last < i {
            out.push_str(&input[last..i]);
        }
        out.push_str(escaped);
        last = i + 1;
    }
    if last < input.len() {
        out.push_str(&input[last..]);
    }
    Cow::Owned(out)
}

/// صيغ الصور المسموح برفعها بعد التحقق من Magic Bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
}

const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
const JPEG_MAGIC: &[u8; 3] = &[0xFF, 0xD8, 0xFF];

/// السقف الأقصى لأي بُعد مفرد (عرض أو ارتفاع) بالبكسل لمنع هجمات Pixel Flood.
pub const MAX_IMAGE_DIMENSION: u32 = 16_384;

/// السقف الأقصى لإجمالي عدد البكسلات (`width * height`) لمنع استنزاف الذاكرة (`OOM`) عند فك الترميز.
pub const MAX_IMAGE_PIXELS: u64 = 25_000_000;

/// يتحقق من رفع صورة عبر فحص البنية الثنائية لـ PNG/JPEG وسقف الحجم والأبعاد (ضد Pixel Flood)
/// ورفض حمولات HTML/SVG المتنكّرة (Polyglots).
///
/// **ملاحظة إنتاجية:** فحص البايتات الخام عبر `contains_html_polyglot` قد يسبّب إيجابيات كاذبة
/// (False Positives) على البايتات المضغوطة العشوائية؛ في الإنتاج يجب إجراء **فك ترميز كامل مقيَّد
/// بالأبعاد وإعادة ترميز الصورة (`decode + re-encode`)** وتقديم المرفوعات من **أصل معزول
/// (`Isolated Origin`)** مع ترويسة `X-Content-Type-Options: nosniff`.
pub fn validate_image_upload(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<ImageFormat, InjectionError> {
    if bytes.is_empty() || bytes.len() > max_bytes {
        return Err(InjectionError::InvalidUploadSize);
    }

    // 1) التحقق من Magic Bytes وبنية التأطير والأبعاد أولًا قبل مسح الـ Polyglots
    let format = if bytes.starts_with(PNG_MAGIC) {
        validate_png_framing(bytes)?;
        ImageFormat::Png
    } else if bytes.starts_with(JPEG_MAGIC) {
        validate_jpeg_framing(bytes)?;
        ImageFormat::Jpeg
    } else {
        return Err(InjectionError::UnsupportedImageFormat);
    };

    // 2) مسح أحادي التمرير صفري التخصيص لوسوم HTML/SVG/XML ومعالجات الأحداث المتنكّرة
    if contains_html_polyglot(bytes) {
        return Err(InjectionError::PolyglotRejected);
    }

    Ok(format)
}

#[inline]
fn starts_with_ascii_case_insensitive(haystack: &[u8], needle_lower: &[u8]) -> bool {
    haystack.len() >= needle_lower.len()
        && haystack[..needle_lower.len()].eq_ignore_ascii_case(needle_lower)
}

/// فحص استرشادي أحادي التمرير وصفري التخصيص لوسوم HTML/SVG/XML ومعالجات الأحداث داخل بايتات الملف المرفوع.
///
/// **تحذير مهم حول الإيجابيات الكاذبة (False Positives):**
/// البحث عن سلاسل فرعية داخل بايتات مضغوطة عشوائية (مثل دفق `DEFLATE`/`zlib` في PNG أو دفق
/// الإنتروبيا في JPEG) قد يُنتج إيجابيات كاذبة أحيانًا عند مصادفة تسلسلات مثل `<img` أو `onXX=`.
/// في أنظمة الإنتاج، لا يُعتمد على المسح النصي وحده؛ بل يجب:
/// 1. فحص الأبعاد (`width * height`) قبل الفك لمنع `Pixel Flood` / `OOM`.
/// 2. فك ترميز الصورة بالكامل وإعادة ترميزها (`dimension-bounded decode + re-encode`).
/// 3. تقديم ملفات المستخدمين من **أصل معزول (`Isolated Origin`)** مع ترويسة
///    `X-Content-Type-Options: nosniff`.
fn contains_html_polyglot(bytes: &[u8]) -> bool {
    const LT_NEEDLES: &[&[u8]] = &[
        b"<svg",
        b"<html",
        b"<script",
        b"<?xml",
        b"<!doctype",
        b"<img",
        b"<body",
        b"<iframe",
        b"<object",
        b"<embed",
        b"<style",
        b"<meta",
        b"<base",
        b"<form",
        b"<link",
    ];

    let mut seen_lt = false;
    for i in 0..bytes.len() {
        let b = bytes[i];
        match b {
            b'<' => {
                seen_lt = true;
                let tail = &bytes[i..];
                if LT_NEEDLES
                    .iter()
                    .any(|needle| starts_with_ascii_case_insensitive(tail, needle))
                {
                    return true;
                }
            }
            b'j' | b'J' => {
                if starts_with_ascii_case_insensitive(&bytes[i..], b"javascript:") {
                    return true;
                }
            }
            _ if seen_lt
                && (b.is_ascii_whitespace() || matches!(b, b'/' | b'"' | b'\''))
                && i + 4 < bytes.len()
                && bytes[i + 1].eq_ignore_ascii_case(&b'o')
                && bytes[i + 2].eq_ignore_ascii_case(&b'n') =>
            {
                let mut j = i + 3;
                let mut alpha_len = 0usize;
                while j < bytes.len() && bytes[j].is_ascii_alphabetic() && alpha_len < 32 {
                    j += 1;
                    alpha_len += 1;
                }
                if alpha_len >= 2 {
                    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b'=') {
                        return true;
                    }
                }
            }
            _ => {}
        }
    }
    false
}

fn crc32_ieee(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn validate_png_framing(bytes: &[u8]) -> Result<(), InjectionError> {
    if !bytes.starts_with(PNG_MAGIC) {
        return Err(InjectionError::UnsupportedImageFormat);
    }

    let mut pos = PNG_MAGIC.len();
    let mut seen_ihdr = false;

    while pos < bytes.len() {
        let header_end = pos
            .checked_add(8)
            .ok_or(InjectionError::UnsupportedImageFormat)?;
        let header = bytes
            .get(pos..header_end)
            .ok_or(InjectionError::UnsupportedImageFormat)?;
        let raw_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if raw_len > i32::MAX as u32 {
            return Err(InjectionError::UnsupportedImageFormat);
        }
        let data_len =
            usize::try_from(raw_len).map_err(|_| InjectionError::UnsupportedImageFormat)?;
        let chunk_type = &header[4..8];
        if !chunk_type.iter().all(u8::is_ascii_alphabetic) {
            return Err(InjectionError::UnsupportedImageFormat);
        }

        let data_end = header_end
            .checked_add(data_len)
            .ok_or(InjectionError::UnsupportedImageFormat)?;
        let chunk_end = data_end
            .checked_add(4)
            .ok_or(InjectionError::UnsupportedImageFormat)?;
        let data = bytes
            .get(header_end..data_end)
            .ok_or(InjectionError::UnsupportedImageFormat)?;
        let crc_bytes = bytes
            .get(data_end..chunk_end)
            .ok_or(InjectionError::UnsupportedImageFormat)?;

        // التحقق من CRC-32 (IEEE 802.3) على (chunk_type || data) لكل مقطع PNG
        let expected_crc = crc32_ieee(&bytes[pos + 4..data_end]);
        let provided_crc =
            u32::from_be_bytes([crc_bytes[0], crc_bytes[1], crc_bytes[2], crc_bytes[3]]);
        if expected_crc != provided_crc {
            return Err(InjectionError::UnsupportedImageFormat);
        }

        if !seen_ihdr {
            if chunk_type != b"IHDR" || data_len != 13 {
                return Err(InjectionError::UnsupportedImageFormat);
            }
            let width = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            let height = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
            if width == 0 || height == 0 {
                return Err(InjectionError::UnsupportedImageFormat);
            }
            let total_pixels = u64::from(width).saturating_mul(u64::from(height));
            if width > MAX_IMAGE_DIMENSION
                || height > MAX_IMAGE_DIMENSION
                || total_pixels > MAX_IMAGE_PIXELS
            {
                return Err(InjectionError::ImageDimensionsExceeded);
            }
            seen_ihdr = true;
        } else if chunk_type == b"IHDR" {
            return Err(InjectionError::UnsupportedImageFormat);
        } else if chunk_type == b"IEND" {
            if data_len != 0 || chunk_end != bytes.len() {
                return Err(InjectionError::UnsupportedImageFormat);
            }
            return Ok(());
        }

        pos = chunk_end;
    }

    Err(InjectionError::UnsupportedImageFormat)
}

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

fn scan_jpeg_markers<'a, F>(bytes: &'a [u8], mut on_part: F) -> Result<(), InjectionError>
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
            let total_pixels = u64::from(width).saturating_mul(u64::from(height));
            if width > MAX_IMAGE_DIMENSION
                || height > MAX_IMAGE_DIMENSION
                || total_pixels > MAX_IMAGE_PIXELS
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

fn validate_jpeg_framing(bytes: &[u8]) -> Result<(), InjectionError> {
    scan_jpeg_markers(bytes, |_| ())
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
    scan_jpeg_markers(bytes, |part| {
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
/// من صورة JPEG دون أي `panic!` مع دعم بايتات الحشو `0xFF` والعلامات المستقلة.
pub fn strip_jpeg_exif_metadata(bytes: &[u8]) -> Result<Vec<u8>, InjectionError> {
    let mut out = Vec::with_capacity(bytes.len());
    if bytes.len() >= 2 {
        out.extend_from_slice(&bytes[..2]);
    }
    scan_jpeg_markers(bytes, |part| match part {
        JpegPart::Standalone(raw) | JpegPart::EntropyScan(raw) | JpegPart::Eoi(raw) => {
            out.extend_from_slice(raw);
        }
        JpegPart::Segment {
            marker,
            raw,
            payload,
        } => {
            if !is_jpeg_metadata_segment(marker, payload) {
                out.extend_from_slice(raw);
            }
        }
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_by_allowlist_blocks_sql_injection() {
        const CONST_DEFAULT_ORDER: &str = OrderByClause {
            column: SortColumn::CreatedAt,
            direction: SortDirection::Desc,
        }
        .to_sql();
        assert_eq!(CONST_DEFAULT_ORDER, "ORDER BY created_at DESC");

        let ok = OrderByClause::parse("created_at", "desc").unwrap();
        let sql: &'static str = ok.to_sql();
        assert_eq!(sql, "ORDER BY created_at DESC");

        let all_pairs = [
            (
                SortColumn::CreatedAt,
                SortDirection::Asc,
                "ORDER BY created_at ASC",
            ),
            (
                SortColumn::CreatedAt,
                SortDirection::Desc,
                "ORDER BY created_at DESC",
            ),
            (
                SortColumn::UpdatedAt,
                SortDirection::Asc,
                "ORDER BY updated_at ASC",
            ),
            (
                SortColumn::UpdatedAt,
                SortDirection::Desc,
                "ORDER BY updated_at DESC",
            ),
            (SortColumn::Email, SortDirection::Asc, "ORDER BY email ASC"),
            (
                SortColumn::Email,
                SortDirection::Desc,
                "ORDER BY email DESC",
            ),
            (
                SortColumn::InvoiceTotal,
                SortDirection::Asc,
                "ORDER BY invoice_total ASC",
            ),
            (
                SortColumn::InvoiceTotal,
                SortDirection::Desc,
                "ORDER BY invoice_total DESC",
            ),
        ];
        for (column, direction, expected) in all_pairs {
            let clause = OrderByClause { column, direction };
            assert_eq!(clause.to_sql(), expected);
        }

        assert_eq!(
            OrderByClause::parse("created_at; DROP TABLE users--", "asc"),
            Err(InjectionError::DisallowedSortColumn)
        );
        assert_eq!(
            OrderByClause::parse("email", "ASC; --"),
            Err(InjectionError::DisallowedSortDirection)
        );
    }

    #[test]
    fn safe_join_blocks_traversal_and_zip_slip() {
        let base = Path::new("/srv/uploads");
        assert_eq!(
            safe_join_relative_path(base, "avatars/u1/pic.png").unwrap(),
            PathBuf::from("/srv/uploads/avatars/u1/pic.png")
        );
        assert_eq!(
            safe_join_relative_path(base, "../../etc/passwd"),
            Err(InjectionError::UnsafePath)
        );
        assert_eq!(
            safe_join_relative_path(base, "/etc/passwd"),
            Err(InjectionError::UnsafePath)
        );
        assert_eq!(
            safe_join_relative_path(base, "a\\..\\b"),
            Err(InjectionError::UnsafePath)
        );
        assert_eq!(
            safe_join_relative_path(base, "file.png\0.txt"),
            Err(InjectionError::UnsafePath)
        );
        for ctrl in [
            "avatars/u1/pic\n.png",
            "avatars/u1/pic\r.png",
            "avatars/u1/\tpic.png",
            "avatars/u1/pic\x1b.png",
            "avatars/u1/pic\x7f.png",
        ] {
            assert_eq!(
                safe_join_relative_path(base, ctrl),
                Err(InjectionError::UnsafePath),
                "expected control character path to be rejected: {ctrl:?}"
            );
        }
    }

    fn minimal_valid_png() -> Vec<u8> {
        vec![
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // PNG signature
            0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R', // IHDR length=13
            0x00, 0x00, 0x00, 0x01, // width=1
            0x00, 0x00, 0x00, 0x01, // height=1
            0x08, 0x02, 0x00, 0x00, 0x00, // 8-bit RGB
            0x90, 0x77, 0x53, 0xDE, // IHDR CRC
            0x00, 0x00, 0x00, 0x00, b'I', b'E', b'N', b'D', // IEND length=0
            0xAE, 0x42, 0x60, 0x82, // IEND CRC
        ]
    }

    fn append_png_chunk(buf: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
        buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let crc_start = buf.len();
        buf.extend_from_slice(chunk_type);
        buf.extend_from_slice(data);
        let crc = crc32_ieee(&buf[crc_start..]);
        buf.extend_from_slice(&crc.to_be_bytes());
    }

    #[test]
    fn html_escaping_and_magic_byte_validation() {
        let clean = escape_html("plain safe text 123");
        assert!(matches!(clean, Cow::Borrowed("plain safe text 123")));
        let escaped = escape_html(r#"<script>alert("x")</script>"#);
        assert!(matches!(escaped, Cow::Owned(_)));
        assert_eq!(escaped, "&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt;");

        let png = minimal_valid_png();
        assert_eq!(validate_image_upload(&png, 1024).unwrap(), ImageFormat::Png);

        let valid_jpeg = [
            0xFF, 0xD8, // SOI
            0xFF, 0xE0, 0x00, 0x04, b'O', b'K', // APP0
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
            0x00, // SOF0 1x1
            0xFF, 0xD9, // EOI
        ];
        assert_eq!(
            validate_image_upload(&valid_jpeg, 1024).unwrap(),
            ImageFormat::Jpeg
        );

        // Non-image HTML/SVG fails immediately on magic-byte check before polyglot scan
        let svg_disguised = b"<svg onload=alert(1)></svg>";
        assert_eq!(
            validate_image_upload(svg_disguised, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // Malformed PNG header with HTML fails on PNG framing check first
        let bad_png_polyglot = b"\x89PNG\r\n\x1a\n<html><script>alert(1)</script></html>";
        assert_eq!(
            validate_image_upload(bad_png_polyglot, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // Validly framed PNG containing HTML/script polyglot past byte 512 is rejected as PolyglotRejected
        let mut deep_payload = vec![b'A'; 600];
        deep_payload.extend_from_slice(b"<SCRIPT>alert(1)</SCRIPT>");
        let mut deep_polyglot = Vec::from(PNG_MAGIC.as_slice());
        append_png_chunk(
            &mut deep_polyglot,
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        );
        append_png_chunk(&mut deep_polyglot, b"tEXt", &deep_payload);
        append_png_chunk(&mut deep_polyglot, b"IEND", &[]);
        assert_eq!(
            validate_image_upload(&deep_polyglot, 2048),
            Err(InjectionError::PolyglotRejected)
        );
    }

    #[test]
    fn image_upload_rejects_html_event_polyglots_truncated_and_trailing_payloads() {
        // Validly framed PNG and JPEG carrying HTML event-handler / javascript: polyglots
        for payload in [
            b"Comment\0<img src=x onerror=alert(1)>".as_slice(),
            b"Comment\0<div onmouseover = alert(1)>".as_slice(),
            b"Comment\0JavaScript:alert(1)".as_slice(),
        ] {
            let mut polyglot_png = Vec::from(PNG_MAGIC.as_slice());
            append_png_chunk(
                &mut polyglot_png,
                b"IHDR",
                &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
            );
            append_png_chunk(&mut polyglot_png, b"tEXt", payload);
            append_png_chunk(&mut polyglot_png, b"IEND", &[]);
            assert_eq!(
                validate_image_upload(&polyglot_png, 1024),
                Err(InjectionError::PolyglotRejected)
            );
        }

        // Validly framed JPEG with HTML body event-handler inside COM segment
        let com_payload = b"<body onload=alert(1)>";
        let com_len = (com_payload.len() + 2) as u16;
        let mut polyglot_jpeg = vec![0xFF, 0xD8, 0xFF, 0xFE];
        polyglot_jpeg.extend_from_slice(&com_len.to_be_bytes());
        polyglot_jpeg.extend_from_slice(com_payload);
        polyglot_jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF,
            0xD9,
        ]);
        assert_eq!(
            validate_image_upload(&polyglot_jpeg, 1024),
            Err(InjectionError::PolyglotRejected)
        );

        // Truncated JPEG header with HTML fails on JPEG framing check first
        assert_eq!(
            validate_image_upload(b"\xFF\xD8\xFF<body onload=alert(1)>", 1024),
            Err(InjectionError::MalformedJpeg)
        );

        // Truncated PNG (missing IHDR payload and IEND)
        let truncated_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        assert_eq!(
            validate_image_upload(truncated_png, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // PNG with crafted huge length must fail cleanly without overflow or panic
        let overflow_len_png = [
            0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, // magic
            0xFF, 0xFF, 0xFF, 0xFF, b'I', b'H', b'D', b'R', // u32::MAX chunk length
        ];
        assert_eq!(
            validate_image_upload(&overflow_len_png, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // PNG with zero width in IHDR
        let mut zero_dim_png = minimal_valid_png();
        zero_dim_png[19] = 0; // width = 0
        assert_eq!(
            validate_image_upload(&zero_dim_png, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // PNG with trailing bytes after IEND
        let mut trailing_png = minimal_valid_png();
        trailing_png.extend_from_slice(b"TRAILING_DATA");
        assert_eq!(
            validate_image_upload(&trailing_png, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // Truncated JPEG missing EOI
        let truncated_jpeg = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, b'O', b'K'];
        assert_eq!(
            validate_image_upload(&truncated_jpeg, 1024),
            Err(InjectionError::MalformedJpeg)
        );

        // JPEG with trailing bytes after EOI
        let trailing_jpeg = [
            0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, b'O', b'K', 0xFF, 0xD9, b'X', b'Y',
        ];
        assert_eq!(
            validate_image_upload(&trailing_jpeg, 1024),
            Err(InjectionError::MalformedJpeg)
        );
    }

    const MINIMAL_SOF0: [u8; 13] = [
        0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00,
    ];

    #[test]
    fn jpeg_exif_metadata_is_detected_and_stripped() {
        // Minimal synthetic JPEG: SOI + APP1(Exif\0\0GPS) + SOF0(1x1) + EOI
        let mut jpeg = vec![0xFF, 0xD8];
        let exif_payload = b"Exif\0\0GPS:24.7136,46.6753";
        let seg_len = (exif_payload.len() + 2) as u16;
        jpeg.push(0xFF);
        jpeg.push(0xE1);
        jpeg.extend_from_slice(&seg_len.to_be_bytes());
        jpeg.extend_from_slice(exif_payload);
        jpeg.extend_from_slice(&MINIMAL_SOF0);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
        let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
        assert!(!has_jpeg_exif_metadata(&stripped).unwrap());
        let mut expected = vec![0xFF, 0xD8];
        expected.extend_from_slice(&MINIMAL_SOF0);
        expected.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(stripped, expected);
    }

    #[test]
    fn jpeg_handles_fill_bytes_standalone_markers_and_strips_xmp_iptc_com() {
        fn push_segment(buf: &mut Vec<u8>, fill_count: usize, marker: u8, payload: &[u8]) {
            for _ in 0..fill_count {
                buf.push(0xFF);
            }
            buf.push(marker);
            let len = (payload.len() + 2) as u16;
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(payload);
        }

        let mut jpeg = vec![0xFF, 0xD8];
        // Standalone TEM (0x01) and RST0 (0xD0) with 0xFF fill bytes
        jpeg.extend_from_slice(&[0xFF, 0xFF, 0x01, 0xFF, 0xD0]);
        // Non-metadata APP0 (JFIF) should be preserved
        push_segment(&mut jpeg, 2, 0xE0, b"JFIF\0\x01\x01");
        // XMP in APP1
        push_segment(&mut jpeg, 2, 0xE1, b"http://ns.adobe.com/xap/1.0/\0<xmp/>");
        // IPTC in APP13
        push_segment(&mut jpeg, 1, 0xED, b"Photoshop 3.0\08BIM");
        // COM comment
        push_segment(&mut jpeg, 1, 0xFE, b"secret-camera-comment");
        jpeg.extend_from_slice(&MINIMAL_SOF0);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
        let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
        assert!(!has_jpeg_exif_metadata(&stripped).unwrap());

        let mut expected = vec![0xFF, 0xD8, 0xFF, 0xFF, 0x01, 0xFF, 0xD0];
        push_segment(&mut expected, 2, 0xE0, b"JFIF\0\x01\x01");
        expected.extend_from_slice(&MINIMAL_SOF0);
        expected.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(stripped, expected);
    }

    #[test]
    fn jpeg_scans_past_sos_handles_byte_stuffing_and_rejects_frameless_or_trailing() {
        fn push_segment(buf: &mut Vec<u8>, fill_count: usize, marker: u8, payload: &[u8]) {
            for _ in 0..fill_count {
                buf.push(0xFF);
            }
            buf.push(marker);
            let len = (payload.len() + 2) as u16;
            buf.extend_from_slice(&len.to_be_bytes());
            buf.extend_from_slice(payload);
        }

        // Progressive / multi-scan JPEG with valid SOF0, stuffed 0xFF 0x00, RST0..RST1,
        // and post-SOS metadata segments.
        let sos_header = [0x01, 0x01, 0x00, 0x00, 0x3F, 0x00];
        let entropy_scan_1 = [
            0x12, 0xFF, 0x00, 0x34, 0xFF, 0xD0, 0x56, 0xFF, 0xFF, 0xD1, 0x78,
        ];
        let entropy_scan_2 = [0xAB, 0xFF, 0x00, 0xCD];

        let mut jpeg = vec![0xFF, 0xD8];
        jpeg.extend_from_slice(&MINIMAL_SOF0);
        push_segment(&mut jpeg, 1, 0xDA, &sos_header);
        jpeg.extend_from_slice(&entropy_scan_1);
        // Post-SOS EXIF, XMP, IPTC, and COM segments
        push_segment(&mut jpeg, 2, 0xE1, b"Exif\0\0GPS:secret");
        push_segment(&mut jpeg, 1, 0xE1, b"http://ns.adobe.com/xap/1.0/\0<xmp/>");
        push_segment(&mut jpeg, 1, 0xED, b"Photoshop 3.0\08BIM");
        push_segment(&mut jpeg, 1, 0xFE, b"hidden-after-sos");
        // Second scan
        push_segment(&mut jpeg, 1, 0xDA, &sos_header);
        jpeg.extend_from_slice(&entropy_scan_2);
        jpeg.extend_from_slice(&[0xFF, 0xD9]);

        assert!(has_jpeg_exif_metadata(&jpeg).unwrap());
        let stripped = strip_jpeg_exif_metadata(&jpeg).unwrap();
        assert!(!has_jpeg_exif_metadata(&stripped).unwrap());

        let mut expected = vec![0xFF, 0xD8];
        expected.extend_from_slice(&MINIMAL_SOF0);
        push_segment(&mut expected, 1, 0xDA, &sos_header);
        expected.extend_from_slice(&entropy_scan_1);
        push_segment(&mut expected, 1, 0xDA, &sos_header);
        expected.extend_from_slice(&entropy_scan_2);
        expected.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(stripped, expected);

        // Trailing post-EOI EXIF payload must fail closed with MalformedJpeg
        let mut trailing_exif_jpeg = vec![0xFF, 0xD8];
        trailing_exif_jpeg.extend_from_slice(&MINIMAL_SOF0);
        trailing_exif_jpeg.extend_from_slice(&[0xFF, 0xD9]);
        push_segment(&mut trailing_exif_jpeg, 1, 0xE1, b"Exif\0\0GPS:post-eoi");
        assert_eq!(
            validate_image_upload(&trailing_exif_jpeg, 1024),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            has_jpeg_exif_metadata(&trailing_exif_jpeg),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&trailing_exif_jpeg),
            Err(InjectionError::MalformedJpeg)
        );

        // Frameless JPEGs (missing SOF0) must fail closed with MalformedJpeg
        let mut frameless_exif = vec![0xFF, 0xD8];
        push_segment(&mut frameless_exif, 1, 0xE1, b"Exif\0\0GPS:no-sof");
        frameless_exif.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(
            validate_image_upload(&frameless_exif, 1024),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            has_jpeg_exif_metadata(&frameless_exif),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&frameless_exif),
            Err(InjectionError::MalformedJpeg)
        );

        let mut frameless_sos = vec![0xFF, 0xD8];
        push_segment(&mut frameless_sos, 1, 0xDA, &sos_header);
        frameless_sos.extend_from_slice(&entropy_scan_2);
        frameless_sos.extend_from_slice(&[0xFF, 0xD9]);
        assert_eq!(
            has_jpeg_exif_metadata(&frameless_sos),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&frameless_sos),
            Err(InjectionError::MalformedJpeg)
        );

        // Truncated streams missing EOI must fail with MalformedJpeg in both functions
        let truncated_no_eoi = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0x01, 0x02];
        assert_eq!(
            has_jpeg_exif_metadata(&truncated_no_eoi),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&truncated_no_eoi),
            Err(InjectionError::MalformedJpeg)
        );

        let mut truncated_in_scan = vec![0xFF, 0xD8];
        truncated_in_scan.extend_from_slice(&MINIMAL_SOF0);
        push_segment(&mut truncated_in_scan, 1, 0xDA, &sos_header);
        truncated_in_scan.extend_from_slice(&[0x12, 0xFF, 0x00, 0x34]);
        assert_eq!(
            has_jpeg_exif_metadata(&truncated_in_scan),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&truncated_in_scan),
            Err(InjectionError::MalformedJpeg)
        );

        let mut truncated_at_ff = vec![0xFF, 0xD8];
        truncated_at_ff.extend_from_slice(&MINIMAL_SOF0);
        push_segment(&mut truncated_at_ff, 1, 0xDA, &sos_header);
        truncated_at_ff.extend_from_slice(&[0x12, 0xFF, 0xFF]);
        assert_eq!(
            has_jpeg_exif_metadata(&truncated_at_ff),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&truncated_at_ff),
            Err(InjectionError::MalformedJpeg)
        );
    }

    fn build_png_with_dimensions(width: u32, height: u32) -> Vec<u8> {
        let mut png = Vec::from(PNG_MAGIC.as_slice());
        // IHDR length = 13
        png.extend_from_slice(&13u32.to_be_bytes());
        let crc_start = png.len();
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&width.to_be_bytes());
        png.extend_from_slice(&height.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]); // 8-bit RGB
        let crc = crc32_ieee(&png[crc_start..]);
        png.extend_from_slice(&crc.to_be_bytes());
        // IEND
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0xAE, 0x42, 0x60, 0x82]);
        png
    }

    #[test]
    fn png_framing_rejects_zero_dimensions_pixel_flood_and_bad_ihdr_crc() {
        // Zero width and zero height (even with valid CRC-32) are rejected
        let zero_w = build_png_with_dimensions(0, 100);
        assert_eq!(
            validate_image_upload(&zero_w, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );
        let zero_h = build_png_with_dimensions(100, 0);
        assert_eq!(
            validate_image_upload(&zero_h, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // Pixel Flood: 65535 x 65535 (~4.29B pixels = ~16 GiB RGBA OOM) with valid CRC-32
        let pixel_flood = build_png_with_dimensions(65_535, 65_535);
        assert_eq!(
            validate_image_upload(&pixel_flood, 1024),
            Err(InjectionError::ImageDimensionsExceeded)
        );

        // Exceeds total pixel ceiling even though each side <= MAX_IMAGE_DIMENSION (10000 x 10000 = 100M > 25M)
        let pixel_cap_exceeded = build_png_with_dimensions(10_000, 10_000);
        assert_eq!(
            validate_image_upload(&pixel_cap_exceeded, 1024),
            Err(InjectionError::ImageDimensionsExceeded)
        );

        // Valid bounded dimensions pass
        let ok_png = build_png_with_dimensions(1920, 1080);
        assert_eq!(
            validate_image_upload(&ok_png, 1024).unwrap(),
            ImageFormat::Png
        );

        // Corrupted IHDR CRC-32 is rejected
        let mut bad_crc = build_png_with_dimensions(100, 100);
        bad_crc[29] ^= 0xFF;
        assert_eq!(
            validate_image_upload(&bad_crc, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );
    }

    fn build_jpeg_with_dimensions(sof_marker: u8, width: u16, height: u16) -> Vec<u8> {
        let mut jpeg = vec![0xFF, 0xD8]; // SOI
        jpeg.extend_from_slice(&[0xFF, sof_marker]);
        jpeg.extend_from_slice(&11u16.to_be_bytes()); // Lf = 11 (8-byte header + 1 component)
        jpeg.push(8); // 8-bit sample precision
        jpeg.extend_from_slice(&height.to_be_bytes()); // Y (height)
        jpeg.extend_from_slice(&width.to_be_bytes()); // X (width)
        jpeg.extend_from_slice(&[1, 1, 0x11, 0x00]); // Nf = 1 + component spec
        jpeg.extend_from_slice(&[0xFF, 0xD9]); // EOI
        jpeg
    }

    #[test]
    fn jpeg_framing_enforces_sof_dimensions_pixel_flood_and_required_sof() {
        // Valid bounded JPEG (SOF0 1920x1080) passes
        let ok_jpeg = build_jpeg_with_dimensions(0xC0, 1920, 1080);
        assert_eq!(
            validate_image_upload(&ok_jpeg, 1024).unwrap(),
            ImageFormat::Jpeg
        );

        // Pixel Flood: 65535 x 65535 in SOF0 and progressive SOF2 -> ImageDimensionsExceeded
        let flood_sof0 = build_jpeg_with_dimensions(0xC0, 65_535, 65_535);
        assert_eq!(
            validate_image_upload(&flood_sof0, 1024),
            Err(InjectionError::ImageDimensionsExceeded)
        );
        let flood_sof2 = build_jpeg_with_dimensions(0xC2, 65_535, 65_535);
        assert_eq!(
            validate_image_upload(&flood_sof2, 1024),
            Err(InjectionError::ImageDimensionsExceeded)
        );

        // Exceeds MAX_IMAGE_PIXELS even though each side <= MAX_IMAGE_DIMENSION (10000 x 10000 = 100M > 25M)
        let pixel_cap_jpeg = build_jpeg_with_dimensions(0xC0, 10_000, 10_000);
        assert_eq!(
            validate_image_upload(&pixel_cap_jpeg, 1024),
            Err(InjectionError::ImageDimensionsExceeded)
        );

        // Exceeds MAX_IMAGE_DIMENSION on a single axis (20000 x 1)
        let wide_jpeg = build_jpeg_with_dimensions(0xC0, 20_000, 1);
        assert_eq!(
            validate_image_upload(&wide_jpeg, 1024),
            Err(InjectionError::ImageDimensionsExceeded)
        );

        // Zero width or zero height (including DNL height == 0) -> MalformedJpeg
        let zero_w = build_jpeg_with_dimensions(0xC0, 0, 100);
        assert_eq!(
            validate_image_upload(&zero_w, 1024),
            Err(InjectionError::MalformedJpeg)
        );
        let zero_h = build_jpeg_with_dimensions(0xC0, 100, 0);
        assert_eq!(
            validate_image_upload(&zero_h, 1024),
            Err(InjectionError::MalformedJpeg)
        );

        // Truncated SOF segment (seg_len < 8) -> MalformedJpeg
        let truncated_sof = [
            0xFF, 0xD8, // SOI
            0xFF, 0xC0, 0x00, 0x06, 0x08, 0x00, 0x01, 0x00, // Lf = 6 < 8
            0xFF, 0xD9, // EOI
        ];
        assert_eq!(
            validate_image_upload(&truncated_sof, 1024),
            Err(InjectionError::MalformedJpeg)
        );

        // Missing SOF before EOI -> MalformedJpeg
        let missing_sof_eoi = [0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, b'O', b'K', 0xFF, 0xD9];
        assert_eq!(
            validate_image_upload(&missing_sof_eoi, 1024),
            Err(InjectionError::MalformedJpeg)
        );

        // SOS appearing before any SOF -> MalformedJpeg
        let sos_before_sof = [
            0xFF, 0xD8, // SOI
            0xFF, 0xDA, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3F, 0x00, // SOS
            0x12, 0x34, // entropy data
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11,
            0x00, // late SOF0
            0xFF, 0xD9, // EOI
        ];
        assert_eq!(
            validate_image_upload(&sos_before_sof, 1024),
            Err(InjectionError::MalformedJpeg)
        );
    }

    #[test]
    fn jpeg_rejects_nested_soi_exif_smuggling_while_preserving_fill_and_restart_markers() {
        // Nested SOI (0xFF 0xD8) crafted to smuggle an APP1 Exif segment inside the fake length
        let exif_payload = b"Exif\0\0GPS:24.7136,46.6753";
        let app1_len = (exif_payload.len() + 2) as u16;
        let mut smuggled_app1 = vec![0xFF, 0xE1];
        smuggled_app1.extend_from_slice(&app1_len.to_be_bytes());
        smuggled_app1.extend_from_slice(exif_payload);

        let fake_soi_len = (smuggled_app1.len() + 2) as u16;
        let mut nested_soi_jpeg = vec![0xFF, 0xD8]; // Initial SOI
        nested_soi_jpeg.extend_from_slice(&[0xFF, 0xD8]); // Nested SOI
        nested_soi_jpeg.extend_from_slice(&fake_soi_len.to_be_bytes());
        nested_soi_jpeg.extend_from_slice(&smuggled_app1);
        // Valid 1x1 SOF0 + EOI
        nested_soi_jpeg.extend_from_slice(&[
            0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF,
            0xD9,
        ]);

        assert_eq!(
            validate_image_upload(&nested_soi_jpeg, 1024),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            has_jpeg_exif_metadata(&nested_soi_jpeg),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&nested_soi_jpeg),
            Err(InjectionError::MalformedJpeg)
        );

        // Nested SOI preceded by 0xFF fill bytes is also rejected
        let nested_soi_filled = [
            0xFF, 0xD8, 0xFF, 0xFF, 0xD8, 0x00, 0x02, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
            0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
        ];
        assert_eq!(
            validate_image_upload(&nested_soi_filled, 1024),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            has_jpeg_exif_metadata(&nested_soi_filled),
            Err(InjectionError::MalformedJpeg)
        );
        assert_eq!(
            strip_jpeg_exif_metadata(&nested_soi_filled),
            Err(InjectionError::MalformedJpeg)
        );

        // Valid 0xFF fill bytes + restart markers (0xD0..=0xD7) remain accepted
        let valid_with_fill_and_rst = [
            0xFF, 0xD8, 0xFF, 0xFF, 0xD0, 0xFF, 0xD7, 0xFF, 0xC0, 0x00, 0x0B, 0x08, 0x00, 0x01,
            0x00, 0x01, 0x01, 0x01, 0x11, 0x00, 0xFF, 0xD9,
        ];
        assert_eq!(
            validate_image_upload(&valid_with_fill_and_rst, 1024).unwrap(),
            ImageFormat::Jpeg
        );
        assert!(!has_jpeg_exif_metadata(&valid_with_fill_and_rst).unwrap());
        assert_eq!(
            strip_jpeg_exif_metadata(&valid_with_fill_and_rst).unwrap(),
            valid_with_fill_and_rst
        );
    }

    #[test]
    fn png_framing_verifies_crc32_on_all_chunks_and_blocks_extended_html_polyglots() {
        // Valid PNG with IHDR + IDAT + tEXt + IEND passes
        let mut valid_png = Vec::from(PNG_MAGIC.as_slice());
        append_png_chunk(
            &mut valid_png,
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        );
        append_png_chunk(
            &mut valid_png,
            b"IDAT",
            b"\x78\x9c\x63\x00\x00\x00\x02\x00\x01",
        );
        append_png_chunk(&mut valid_png, b"tEXt", b"Comment\0safe");
        append_png_chunk(&mut valid_png, b"IEND", &[]);
        assert_eq!(
            validate_image_upload(&valid_png, 1024).unwrap(),
            ImageFormat::Png
        );

        // Corrupted IEND CRC-32 must be rejected
        let mut bad_iend_crc = minimal_valid_png();
        let last_idx = bad_iend_crc.len() - 1;
        bad_iend_crc[last_idx] ^= 0x01;
        assert_eq!(
            validate_image_upload(&bad_iend_crc, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // Corrupted IDAT CRC-32 must be rejected
        let mut bad_idat_crc = Vec::from(PNG_MAGIC.as_slice());
        append_png_chunk(
            &mut bad_idat_crc,
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        );
        append_png_chunk(&mut bad_idat_crc, b"IDAT", b"pixeldata");
        let idat_crc_idx = bad_idat_crc.len() - 1;
        bad_idat_crc[idat_crc_idx] ^= 0xFF;
        append_png_chunk(&mut bad_idat_crc, b"IEND", &[]);
        assert_eq!(
            validate_image_upload(&bad_idat_crc, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // Corrupted tEXt CRC-32 must be rejected
        let mut bad_text_crc = Vec::from(PNG_MAGIC.as_slice());
        append_png_chunk(
            &mut bad_text_crc,
            b"IHDR",
            &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
        );
        append_png_chunk(&mut bad_text_crc, b"tEXt", b"Author\0alice");
        let text_crc_idx = bad_text_crc.len() - 1;
        bad_text_crc[text_crc_idx] ^= 0xFF;
        append_png_chunk(&mut bad_text_crc, b"IEND", &[]);
        assert_eq!(
            validate_image_upload(&bad_text_crc, 1024),
            Err(InjectionError::UnsupportedImageFormat)
        );

        // Extended HTML polyglot tags (<meta, <base, <form, <link) inside valid PNG tEXt chunks
        for payload in [
            b"Comment\0<meta http-equiv=\"refresh\" content=\"0;url=https://evil.example\">"
                .as_slice(),
            b"Comment\0<BASE href=\"https://evil.example/\">".as_slice(),
            b"Comment\0<form action=\"https://evil.example/steal\"></form>".as_slice(),
            b"Comment\0<link rel=\"stylesheet\" href=\"https://evil.example/x.css\">".as_slice(),
        ] {
            let mut polyglot_png = Vec::from(PNG_MAGIC.as_slice());
            append_png_chunk(
                &mut polyglot_png,
                b"IHDR",
                &[0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0],
            );
            append_png_chunk(&mut polyglot_png, b"tEXt", payload);
            append_png_chunk(&mut polyglot_png, b"IEND", &[]);
            assert_eq!(
                validate_image_upload(&polyglot_png, 2048),
                Err(InjectionError::PolyglotRejected),
                "expected polyglot rejection for payload {:?}",
                String::from_utf8_lossy(payload)
            );
        }
    }
}
