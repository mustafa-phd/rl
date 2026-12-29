//! الدرس 5.4: رفع الملفات المحدود والآمن (`Bounded File Uploads`) — إعادة تصدير مباشرة
//! لعقد حزمة `media-primitives` الموحّد (`MediaFormat`، `MediaLimits`، `MediaPolicy`،
//! `MediaValidationError`، `SafeFilename`، `ValidatedMedia`) دون أي واجهات تغليف مكررة.

pub use media_primitives::{
    IMAGE_FORMATS, MediaFormat, MediaLimits, MediaPolicy, MediaValidationError, SafeFilename,
    ValidatedMedia, strip_image_metadata, strip_image_metadata_with_limits,
    strip_jpeg_exif_metadata, strip_webp_metadata, validate_media,
};

/// السقف الافتراضي لحجم الملف المرفوع في أمثلة الدرس 5.4 (`1 MiB`).
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 1024 * 1024;

/// السقف الأقصى لطول اسم الملف بعد التعقيم.
pub const MAX_FILENAME_LEN: usize = media_primitives::MAX_FILENAME_LEN;

/// ينشئ سياسة الصور الافتراضية للدرس 5.4 (`1 MiB`، صور `PNG`/`JPEG`/`WebP` فقط)
/// فوق باني [`MediaPolicy::try_images_only`] الموحّد في `media-primitives`.
pub fn images_upload_policy() -> Result<MediaPolicy, MediaValidationError> {
    MediaPolicy::try_images_only(DEFAULT_MAX_UPLOAD_BYTES)
}

/// يتحقق من سلامة اسم الملف عبر [`SafeFilename::parse`] مباشرةً دون تحويل أخطاء وسيط.
pub fn validate_filename(filename: &str) -> Result<&str, MediaValidationError> {
    SafeFilename::parse(filename).map(|safe| safe.as_str())
}

/// يتحقق من ملف مرفوع وفق [`MediaPolicy`] ويعيد شاهد [`ValidatedMedia`] الموحّد مباشرةً.
pub fn validate_upload<'a>(
    filename: &'a str,
    declared_content_type: Option<&str>,
    bytes: &'a [u8],
    policy: &MediaPolicy,
) -> Result<ValidatedMedia<'a>, MediaValidationError> {
    policy.validate_media(filename, declared_content_type, bytes)
}

#[cfg(test)]
#[path = "uploads_tests.rs"]
mod tests;
