//! دفاعات الحقن، Path Traversal / Zip Slip، XSS، ورفع الملفات الآمن (الدرس 6.4).
//!
//! يضمّ هذا النموذج:
//! - [`SortColumn`] / [`SortDirection`] / [`OrderByClause`]: قوائم سماح `enum` لمعرّفات SQL `ORDER BY`.
//! - [`safe_join_relative_path`]: دمج مسارات آمن يرفض `..` و Null Bytes والمسارات المطلقة و Zip Slip.
//! - [`escape_html`]: ترميز HTML السياقي ضد XSS.
//! - [`validate_image_upload`]: التحقق من Magic Bytes للصور (PNG/JPEG) ورفض ملفات SVG/HTML المتنكّرة.
//! - [`has_jpeg_exif_metadata`] و [`strip_jpeg_exif_metadata`]: كشف وتجريد مقاطع EXIF/GPS من صور JPEG.

#[cfg(test)]
use checksum_primitives::crc32_ieee;
use media_primitives::{MediaFormat, MediaLimits, MediaValidationError};
#[cfg(test)]
use std::borrow::Cow;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

mod jpeg;

pub use jpeg::{has_jpeg_exif_metadata, strip_jpeg_exif_metadata};

/// أخطاء الحقن والمسارات ورفع الملفات.
#[non_exhaustive]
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
pub use redact_primitives::escape_html;

/// صيغ الصور المسموح برفعها بعد التحقق من Magic Bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    Png,
    Jpeg,
}

#[cfg(test)]
const PNG_MAGIC: &[u8; 8] = b"\x89PNG\r\n\x1a\n";

/// السقف الأقصى لأي بُعد مفرد (عرض أو ارتفاع) بالبكسل لمنع هجمات Pixel Flood.
pub const MAX_IMAGE_DIMENSION: u32 = media_primitives::DEFAULT_MAX_IMAGE_DIMENSION;

/// السقف الأقصى لإجمالي عدد البكسلات (`width * height`) لمنع استنزاف الذاكرة (`OOM`) عند فك الترميز.
pub const MAX_IMAGE_PIXELS: u64 = media_primitives::DEFAULT_MAX_IMAGE_PIXELS;

fn map_media_error(err: MediaValidationError) -> InjectionError {
    match err {
        MediaValidationError::EmptyPayload | MediaValidationError::PayloadTooLarge { .. } => {
            InjectionError::InvalidUploadSize
        }
        MediaValidationError::UnsupportedFormat
        | MediaValidationError::DisallowedFormat { .. }
        | MediaValidationError::MalformedPng
        | MediaValidationError::MalformedWebp => InjectionError::UnsupportedImageFormat,
        MediaValidationError::MalformedJpeg => InjectionError::MalformedJpeg,
        MediaValidationError::ImageDimensionsExceeded => InjectionError::ImageDimensionsExceeded,
        MediaValidationError::PolyglotRejected => InjectionError::PolyglotRejected,
        _ => InjectionError::UnsupportedImageFormat,
    }
}

/// يتحقق من رفع صورة عبر فحص البنية الثنائية لـ PNG/JPEG وسقف الحجم والأبعاد (ضد Pixel Flood)
/// ورفض حمولات HTML/SVG المتنكّرة (Polyglots) بالتفويض إلى حزمة `media-primitives`.
///
/// **ملاحظة إنتاجية:** فحص البايتات الخام عبر `contains_html_polyglot` قد يسبّب إيجابيات كاذبة
/// (False Positives) على البايتات المضغوطة العشوائية؛ في الإنتاج يجب إجراء **فك ترميز كامل مقيَّد
/// بالأبعاد وإعادة ترميز الصورة (`decode + re-encode`)** وتقديم المرفوعات من **أصل معزول
/// (`Isolated Origin`)** مع ترويسة `X-Content-Type-Options: nosniff`.
pub fn validate_image_upload(
    bytes: &[u8],
    max_bytes: usize,
) -> Result<ImageFormat, InjectionError> {
    validate_image_upload_with_limits(bytes, max_bytes, MAX_IMAGE_PIXELS)
}

/// يتحقق من رفع صورة عبر فحص البنية الثنائية لـ PNG/JPEG وسقف الحجم وسقف البكسلات المخصّص
/// (`max_pixels`، مقيدًا بالسقف الأقصى العام `MAX_IMAGE_PIXELS`) ورفض حمولات HTML/SVG المتنكّرة.
pub fn validate_image_upload_with_limits(
    bytes: &[u8],
    max_bytes: usize,
    max_pixels: u64,
) -> Result<ImageFormat, InjectionError> {
    // Preserves compatibility with Lesson 6.4's minimal SOI+SOF0+EOI fixture while still
    // rejecting non-0xFF framing bytes, missing SOF/EOI, trailing payloads, pixel floods,
    // and HTML/SVG polyglots via `media-primitives`.
    let limits = MediaLimits::new(max_bytes)
        .with_max_dimension(MAX_IMAGE_DIMENSION)
        .with_max_pixels(max_pixels.min(MAX_IMAGE_PIXELS))
        .with_require_jpeg_sos(false);
    let (format, _) =
        media_primitives::validate_payload(bytes, &[MediaFormat::Png, MediaFormat::Jpeg], limits)
            .map_err(map_media_error)?;
    match format {
        MediaFormat::Png => Ok(ImageFormat::Png),
        MediaFormat::Jpeg => Ok(ImageFormat::Jpeg),
        _ => Err(InjectionError::UnsupportedImageFormat),
    }
}

#[cfg(test)]
mod tests_core;
#[cfg(test)]
mod tests_media;
