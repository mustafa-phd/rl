//! فحص تأطير صور JPEG وكشف وتجريد مقاطع البيانات الوصفية (`EXIF`/`XMP`/`IPTC`/`COM`)
//! بالتفويض المباشر إلى حزمة `media-primitives`.

use super::InjectionError;
use media_primitives::{MediaLimits, MediaValidationError};

fn map_jpeg_err(err: MediaValidationError) -> InjectionError {
    match err {
        MediaValidationError::EmptyPayload | MediaValidationError::PayloadTooLarge { .. } => {
            InjectionError::InvalidUploadSize
        }
        MediaValidationError::ImageDimensionsExceeded => InjectionError::ImageDimensionsExceeded,
        _ => InjectionError::MalformedJpeg,
    }
}

/// يتحقق مما إذا كانت صورة JPEG تحتوي على مقاطع بيانات وصفية (`Exif`/`XMP` في `APP1`،
/// أو `IPTC` في `APP13`، أو تعليقات `COM`).
pub fn has_jpeg_exif_metadata(bytes: &[u8]) -> Result<bool, InjectionError> {
    media_primitives::has_jpeg_exif_metadata(bytes).map_err(map_jpeg_err)
}

/// مثل [`has_jpeg_exif_metadata`] مع تمرير حدود [`MediaLimits`] مخصّصة (الحجم والأبعاد).
pub fn has_jpeg_exif_metadata_with_limits(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<bool, InjectionError> {
    media_primitives::has_jpeg_exif_metadata_with_limits(bytes, limits).map_err(map_jpeg_err)
}

/// يجرّد مقاطع البيانات الوصفية (`Exif`/`XMP` في `APP1`، `IPTC` في `APP13`، وتعليقات `COM`)
/// من صورة JPEG عبر تمريرتين: تمريرة أولى للتحقق الصارم وحساب الطول النهائي دون أي حجز ذاكرة،
/// وتمريرة ثانية تحجز السعة الدقيقة مرة واحدة فقط للمدخلات الصالحة.
pub fn strip_jpeg_exif_metadata(bytes: &[u8]) -> Result<Vec<u8>, InjectionError> {
    media_primitives::strip_jpeg_exif_metadata(bytes).map_err(map_jpeg_err)
}

/// مثل [`strip_jpeg_exif_metadata`] مع تمرير حدود [`MediaLimits`] مخصّصة (الحجم والأبعاد).
pub fn strip_jpeg_exif_metadata_with_limits(
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<Vec<u8>, InjectionError> {
    media_primitives::strip_jpeg_exif_metadata_with_limits(bytes, limits).map_err(map_jpeg_err)
}
