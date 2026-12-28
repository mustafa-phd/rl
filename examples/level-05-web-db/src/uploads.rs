//! الدرس 5.4: رفع الملفات المحدود والآمن (`Bounded File Uploads`) — سقف حجم صارم،
//! كشف النوع عبر البايتات السحرية (`Magic Bytes`) بدل الثقة بترويسة `Content-Type`
//! أو امتداد الملف، ومطابقة النوع المُعلَن، وتعقيم اسم الملف ضد اجتياز المسار (`Path Traversal`).

use thiserror::Error;

/// السقف الافتراضي لحجم الملف المرفوع (1 MiB).
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 1024 * 1024;

/// السقف الأقصى لطول اسم الملف بعد التعقيم.
pub const MAX_FILENAME_LEN: usize = 128;

/// أنواع MIME المسموح بها بناءً على البايتات السحرية الفعلية للمحتوى.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedMime {
    Png,
    Jpeg,
    Pdf,
    Webp,
}

impl AllowedMime {
    /// يعيد سلسلة MIME القياسية المقابلة للنوع المكتشف.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Pdf => "application/pdf",
            Self::Webp => "image/webp",
        }
    }

    /// يكشف نوع الملف من البايتات السحرية الفعلية (لا يعتمد على امتداد الملف أو `Content-Type`).
    pub fn sniff_magic_bytes(data: &[u8]) -> Option<Self> {
        if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some(Self::Png)
        } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(Self::Jpeg)
        } else if data.starts_with(b"%PDF-") {
            Some(Self::Pdf)
        } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
            Some(Self::Webp)
        } else {
            None
        }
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

/// ملف مرفوع اجتاز فحص الحجم والبايتات السحرية ومطابقة `Content-Type` وتعقيم اسم الملف.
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

    /// يعيد نوع MIME المكتشف فعليًا من البايتات السحرية.
    pub const fn mime(&self) -> AllowedMime {
        self.mime
    }

    /// يعيد بايتات الملف المحقَّقة.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

/// يتحقق من سلامة اسم الملف: غير فارغ، طوله <= `MAX_FILENAME_LEN`، خالٍ من فواصل المسار و`..` ومحارف التحكم.
pub fn validate_filename(filename: &str) -> Result<&str, UploadError> {
    if filename.is_empty()
        || filename.len() > MAX_FILENAME_LEN
        || filename.starts_with('.')
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
    {
        return Err(UploadError::InvalidFilename);
    }
    let valid_chars = filename
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !valid_chars {
        return Err(UploadError::InvalidFilename);
    }
    Ok(filename)
}

/// يتحقق من ملف مرفوع وفق [`UploadPolicy`]:
/// 1. يرفض الحمولات الفارغة أو المتجاوزة لـ `policy.max_bytes()`.
/// 2. يعقّم اسم الملف ضد اجتياز المسار (`Path Traversal`).
/// 3. يكشف النوع الحقيقي عبر البايتات السحرية (`Magic Bytes`) ويتحقق من وجوده في القائمة البيضاء.
/// 4. يتحقق من مطابقة ترويسة `Content-Type` المُعلَنة (إن وُجدت) للنوع المكتشف فعليًا.
pub fn validate_upload<'a>(
    filename: &'a str,
    declared_content_type: Option<&str>,
    bytes: &'a [u8],
    policy: &UploadPolicy,
) -> Result<ValidatedUpload<'a>, UploadError> {
    if bytes.is_empty() {
        return Err(UploadError::EmptyPayload);
    }
    if bytes.len() > policy.max_bytes {
        return Err(UploadError::PayloadTooLarge {
            actual: bytes.len(),
            max: policy.max_bytes,
        });
    }
    let safe_name = validate_filename(filename)?;
    let detected =
        AllowedMime::sniff_magic_bytes(bytes).ok_or(UploadError::UnsupportedMagicBytes)?;
    if !policy.allowed_mimes.contains(&detected) {
        return Err(UploadError::DisallowedMimeType {
            detected: detected.as_str(),
        });
    }
    if let Some(declared) = declared_content_type {
        let base_mime = declared.split(';').next().map(str::trim).unwrap_or("");
        if !base_mime.eq_ignore_ascii_case(detected.as_str()) {
            return Err(UploadError::ContentTypeMismatch {
                detected: detected.as_str(),
            });
        }
    }
    Ok(ValidatedUpload {
        filename: safe_name,
        mime: detected,
        bytes,
    })
}

#[cfg(test)]
#[path = "uploads_tests.rs"]
mod tests;
