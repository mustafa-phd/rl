//! دفاعات الحقن، Path Traversal / Zip Slip، XSS، ورفع الملفات الآمن (الدرس 6.4).
//!
//! يضمّ هذا النموذج:
//! - [`SortColumn`] / [`SortDirection`] / [`OrderByClause`]: قوائم سماح `enum` لمعرّفات SQL `ORDER BY`.
//! - [`safe_join_relative_path`]: دمج مسارات آمن يرفض `..` و Null Bytes والمسارات المطلقة و Zip Slip.
//! - [`escape_html`]: ترميز HTML السياقي ضد XSS.
//! - [`validate_image_upload`]: التحقق من Magic Bytes للصور (PNG/JPEG) ورفض ملفات SVG/HTML المتنكّرة.
//! - [`has_jpeg_exif_metadata`] و [`strip_jpeg_exif_metadata`]: كشف وتجريد مقاطع EXIF/GPS من صور JPEG.

use checksum_primitives::crc32_ieee;
use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

mod jpeg;

use jpeg::validate_jpeg_framing;
pub use jpeg::{has_jpeg_exif_metadata, strip_jpeg_exif_metadata};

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

#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_media;
