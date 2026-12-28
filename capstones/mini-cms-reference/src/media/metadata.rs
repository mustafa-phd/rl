//! Pure-Rust metadata strippers for JPEG, PNG, and WebP containers,
//! delegating strict framing, pixel-flood, and metadata stripping to `media-primitives`.

use std::borrow::Cow;

use media_primitives::MediaValidationError;

use crate::error::CmsError;
use crate::media::AllowedImageMime;

fn map_strip_error(err: MediaValidationError) -> CmsError {
    let msg = match err {
        MediaValidationError::ImageDimensionsExceeded => {
            "image dimensions exceed maximum allowed pixel budget"
        }
        MediaValidationError::MalformedJpeg => "malformed JPEG container framing",
        MediaValidationError::MalformedPng => "malformed PNG container framing or invalid CRC-32",
        MediaValidationError::MalformedWebp => "malformed WebP RIFF container framing",
        _ => "unsupported or malformed image container",
    };
    CmsError::UnsupportedMediaType(Cow::Borrowed(msg))
}

/// Strips EXIF / text / ICC metadata segments from JPEG (`APP1`/`APP2`/`APP13`/`COM`),
/// PNG (`eXIf`/`tEXt`/`zTXt`/`iTXt`/`iCCP`), and WebP (`EXIF`/`XMP `/`ICCP` + `VP8X` flags)
/// after strict container framing and dimension validation.
pub fn strip_image_metadata(mime: AllowedImageMime, bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    media_primitives::strip_image_metadata(mime.into_media_format(), bytes).map_err(map_strip_error)
}

/// Pure-Rust WebP RIFF metadata stripper: removes `EXIF`, `XMP `, and `ICCP` chunks,
/// clears the corresponding `VP8X` header bits (`ICCP=0x20`, `EXIF=0x08`, `XMP=0x04`),
/// rewrites the RIFF payload size, and rejects malformed/truncated or oversized containers.
pub fn strip_webp_metadata(bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    media_primitives::strip_webp_metadata(bytes).map_err(map_strip_error)
}
