//! الدرس 5.4: رفع الملفات المحدود والآمن (`Bounded File Uploads`) — سقف حجم صارم،
//! كشف النوع عبر البايتات السحرية (`Magic Bytes`) بدل الثقة بترويسة `Content-Type`
//! أو امتداد الملف، ومطابقة النوع المُعلَن، وتعقيم اسم الملف ضد اجتياز المسار (`Path Traversal`).

use media_primitives::{MediaFormat, MediaLimits, MediaValidationError, SafeFilename};
pub use media_primitives::{
    strip_image_metadata, strip_image_metadata_with_limits, strip_jpeg_exif_metadata,
    strip_webp_metadata,
};
use thiserror::Error;

/// السقف الافتراضي لحجم الملف المرفوع (1 MiB).
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 1024 * 1024;

/// السقف الأقصى لطول اسم الملف بعد التعقيم.
pub const MAX_FILENAME_LEN: usize = media_primitives::MAX_FILENAME_LEN;

/// أنواع MIME المسموح بها بناءً على البايتات السحرية الفعلية للمحتوى.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedMime {
    Png,
    Jpeg,
    Pdf,
    Webp,
}

impl AllowedMime {
    const fn into_media_format(self) -> MediaFormat {
        match self {
            Self::Png => MediaFormat::Png,
            Self::Jpeg => MediaFormat::Jpeg,
            Self::Pdf => MediaFormat::Pdf,
            Self::Webp => MediaFormat::Webp,
        }
    }

    const fn from_media_format(format: MediaFormat) -> Self {
        match format {
            MediaFormat::Png => Self::Png,
            MediaFormat::Jpeg => Self::Jpeg,
            MediaFormat::Pdf => Self::Pdf,
            MediaFormat::Webp => Self::Webp,
        }
    }

    /// يعيد سلسلة MIME القياسية المقابلة للنوع المكتشف.
    pub const fn as_str(self) -> &'static str {
        self.into_media_format().as_mime()
    }

    /// يكشف نوع الملف من البايتات السحرية الفعلية (لا يعتمد على امتداد الملف أو `Content-Type`).
    pub fn sniff_magic_bytes(data: &[u8]) -> Option<Self> {
        MediaFormat::sniff_magic_bytes(data).map(Self::from_media_format)
    }
}

/// أخطاء التحقق من رفع الملفات المحدود.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum UploadError {
    #[error("uploaded file payload must not be empty")]
    EmptyPayload,
    #[error("uploaded file exceeds size limit ({actual} > {max} bytes)")]
    PayloadTooLarge { actual: usize, max: usize },
    #[error("unrecognized or unsupported file magic bytes")]
    UnsupportedMagicBytes,
    #[error("file type '{detected}' is not permitted by upload policy")]
    DisallowedMimeType { detected: &'static str },
    #[error("declared Content-Type does not match detected file magic bytes '{detected}'")]
    ContentTypeMismatch { detected: &'static str },
    #[error("invalid or unsafe filename")]
    InvalidFilename,
    #[error("malformed image container framing or checksum")]
    MalformedContainer,
    #[error("uploaded image dimensions exceed maximum allowed pixel budget")]
    ImageDimensionsExceeded,
    #[error("uploaded image contains disallowed HTML/SVG/script polyglot signature")]
    PolyglotRejected,
}

impl From<MediaValidationError> for UploadError {
    fn from(err: MediaValidationError) -> Self {
        match err {
            MediaValidationError::EmptyPayload => Self::EmptyPayload,
            MediaValidationError::PayloadTooLarge { actual, max } => {
                Self::PayloadTooLarge { actual, max }
            }
            MediaValidationError::InvalidFilename => Self::InvalidFilename,
            MediaValidationError::UnsupportedFormat => Self::UnsupportedMagicBytes,
            MediaValidationError::DisallowedFormat { detected } => Self::DisallowedMimeType {
                detected: detected.as_mime(),
            },
            MediaValidationError::ContentTypeMismatch { detected } => Self::ContentTypeMismatch {
                detected: detected.as_mime(),
            },
            MediaValidationError::MalformedPng
            | MediaValidationError::MalformedJpeg
            | MediaValidationError::MalformedWebp
            | MediaValidationError::MalformedPdf => Self::MalformedContainer,
            MediaValidationError::ImageDimensionsExceeded => Self::ImageDimensionsExceeded,
            MediaValidationError::PolyglotRejected => Self::PolyglotRejected,
            _ => Self::MalformedContainer,
        }
    }
}

/// سياسة قبول الملفات المرفوعة (سقف الحجم + القائمة البيضاء للأنواع المسموحة).
#[derive(Debug, Clone)]
pub struct UploadPolicy {
    max_bytes: usize,
    allowed_mimes: Vec<AllowedMime>,
}

impl UploadPolicy {
    /// ينشئ سياسة رفع ملفات بسقف حجم صريح وقائمة أنواع MIME مسموحة.
    pub fn new(max_bytes: usize, allowed_mimes: &[AllowedMime]) -> Self {
        Self {
            max_bytes,
            allowed_mimes: allowed_mimes.to_vec(),
        }
    }

    /// سياسة افتراضية لصور المستخدمين (1 MiB، صور PNG/JPEG/WebP فقط).
    pub fn images_default() -> Self {
        Self::new(
            DEFAULT_MAX_UPLOAD_BYTES,
            &[AllowedMime::Png, AllowedMime::Jpeg, AllowedMime::Webp],
        )
    }

    /// يعيد سقف الحجم الأقصى بالبايتات.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }
}

/// ملف مرفوع اجتاز فحص الحجم وتأطير الحاوية والأبعاد ورفض الـ Polyglots ومطابقة `Content-Type`
/// وتعقيم اسم الملف.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedUpload<'a> {
    filename: &'a str,
    mime: AllowedMime,
    bytes: &'a [u8],
}

impl<'a> ValidatedUpload<'a> {
    /// يعيد اسم الملف المحقَّق الآمن (بلا مسارات أو `..` أو بايتات تحكم).
    pub const fn filename(&self) -> &'a str {
        self.filename
    }

    /// يعيد نوع MIME المكتشف فعليًا من البايتات السحرية وتأطير الحاوية.
    pub const fn mime(&self) -> AllowedMime {
        self.mime
    }

    /// يعيد بايتات الملف المحقَّقة.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// يتحقق من سلامة اسم الملف: غير فارغ، طوله <= `MAX_FILENAME_LEN`، خالٍ من فواصل المسار و`..`
/// ومحارف التحكم، عبر [`SafeFilename::parse`].
pub fn validate_filename(filename: &str) -> Result<&str, UploadError> {
    SafeFilename::parse(filename)
        .map(|safe| safe.as_str())
        .map_err(UploadError::from)
}

/// يتحقق من ملف مرفوع وفق [`UploadPolicy`] عبر حزمة `media-primitives`:
/// 1. يرفض الحمولات الفارغة أو المتجاوزة لـ `policy.max_bytes()`.
/// 2. يعقّم اسم الملف ضد اجتياز المسار (`Path Traversal`).
/// 3. يكشف النوع الحقيقي عبر البايتات السحرية (`Magic Bytes`) ويتحقق من وجوده في القائمة البيضاء.
/// 4. يتحقق من مطابقة ترويسة `Content-Type` المُعلَنة (إن وُجدت) للنوع المكتشف فعليًا.
/// 5. يفحص تأطير الحاوية الثنائية (`PNG`/`JPEG`/`WebP`) وسقف الأبعاد (`Pixel Flood`) ويمسح
///    الحمولة بمسح صفري التخصيص ضد حمولات `HTML`/`SVG` متعددة الأوجه (`Polyglots`).
pub fn validate_upload<'a>(
    filename: &'a str,
    declared_content_type: Option<&str>,
    bytes: &'a [u8],
    policy: &UploadPolicy,
) -> Result<ValidatedUpload<'a>, UploadError> {
    let mut allowed = [MediaFormat::Png; 4];
    let mut count = 0usize;
    for &mime in &policy.allowed_mimes {
        let format = mime.into_media_format();
        if !allowed[..count].contains(&format) {
            allowed[count] = format;
            count += 1;
        }
    }

    let limits = MediaLimits::try_new(policy.max_bytes)?;
    let validated = media_primitives::validate_media(
        filename,
        declared_content_type,
        bytes,
        &allowed[..count],
        limits,
    )?;
    Ok(ValidatedUpload {
        filename: validated.filename().as_str(),
        mime: AllowedMime::from_media_format(validated.format()),
        bytes: validated.bytes(),
    })
}

#[cfg(test)]
#[path = "uploads_tests.rs"]
mod tests;
