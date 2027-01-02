#![forbid(unsafe_code)]

//! Shared, zero-allocation media validation and metadata stripping primitives.
//!
//! Provides a single source of truth across examples and capstones for:
//! - Canonical media format detection (`MediaFormat`: PNG, JPEG, WebP, PDF)
//! - Safe filename validation (`SafeFilename<'a>`) against path traversal
//! - Strict container framing and pixel-flood dimension bounds (`MediaLimits`)
//! - Single-pass, zero-allocation HTML/SVG/XML polyglot scanning (`contains_html_polyglot`)
//! - Private-field validated witness type (`ValidatedMedia<'a>`)
//! - Strict two-pass metadata stripping for PNG, JPEG, and WebP (`strip_image_metadata`).

mod jpeg;
mod pdf;
mod png;
mod policy;
mod polyglot;
mod webp;

use thiserror::Error;

pub use crate::jpeg::{
    has_jpeg_exif_metadata, has_jpeg_exif_metadata_with_limits, strip_jpeg_exif_metadata,
    strip_jpeg_exif_metadata_with_limits,
};
pub use crate::png::crc32_ieee;
pub use crate::policy::{IMAGE_FORMATS, MediaPolicy};
pub use crate::polyglot::contains_html_polyglot;
pub use crate::webp::{strip_webp_metadata, strip_webp_metadata_with_limits};

/// Default maximum permitted size for either image dimension (width or height) in pixels.
pub const DEFAULT_MAX_IMAGE_DIMENSION: u32 = 16_384;

/// Hard upper ceiling for either image dimension (width or height) in pixels.
pub const MAX_ALLOWED_IMAGE_DIMENSION: u32 = 32_768;

/// Default maximum permitted total pixel count (`width * height`) to prevent OOM pixel floods.
pub const DEFAULT_MAX_IMAGE_PIXELS: u64 = 25_000_000;

/// Hard upper ceiling for total pixel count (`width * height`).
pub const MAX_ALLOWED_IMAGE_PIXELS: u64 = 100_000_000;

/// Default maximum upload payload size (5 MiB).
pub const DEFAULT_MAX_MEDIA_BYTES: usize = 5 * 1024 * 1024;

/// Hard upper ceiling for upload payload size (64 MiB).
pub const MAX_ALLOWED_MEDIA_BYTES: usize = 64 * 1024 * 1024;

/// Maximum permitted length for a sanitized filename.
pub const MAX_FILENAME_LEN: usize = 128;

/// Supported media formats detected strictly from binary magic bytes and container framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MediaFormat {
    Png,
    Jpeg,
    Webp,
    Pdf,
}

impl MediaFormat {
    /// Returns the canonical MIME type string for this format.
    pub const fn as_mime(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
            Self::Pdf => "application/pdf",
        }
    }

    /// Returns the canonical lowercase file extension (without leading dot).
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::Webp => "webp",
            Self::Pdf => "pdf",
        }
    }

    /// Returns `true` for image formats (`Png`, `Jpeg`, `Webp`).
    pub const fn is_image(self) -> bool {
        matches!(self, Self::Png | Self::Jpeg | Self::Webp)
    }

    /// Detects the leading magic bytes of a payload (caller must still validate full framing).
    pub fn sniff_magic_bytes(data: &[u8]) -> Option<Self> {
        if data.starts_with(png::PNG_MAGIC) {
            Some(Self::Png)
        } else if data.starts_with(jpeg::JPEG_MAGIC) {
            Some(Self::Jpeg)
        } else if data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP".as_slice()) {
            Some(Self::Webp)
        } else if data.starts_with(pdf::PDF_MAGIC) {
            Some(Self::Pdf)
        } else {
            None
        }
    }
}

/// Explicit JPEG framing strictness mode replacing raw `bool` flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JpegFramingMode {
    /// Strict production framing: requires `SOF`, `SOS` (`0xFF 0xDA`), and `EOI` markers.
    RequireSos,
    /// Header-only framing: requires `SOF` and `EOI` without an `SOS` entropy scan.
    AllowHeaderOnly,
}

/// Resource and dimension budgets enforced during media validation.
///
/// All fields are private so callers cannot forge invalid or unbounded limits via struct literals.
///
/// ```compile_fail,E0451
/// use media_primitives::{JpegFramingMode, MediaLimits};
///
/// let _forged = MediaLimits {
///     max_bytes: usize::MAX,
///     max_dimension: u32::MAX,
///     max_pixels: u64::MAX,
///     jpeg_framing_mode: JpegFramingMode::AllowHeaderOnly,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaLimits {
    max_bytes: usize,
    max_dimension: u32,
    max_pixels: u64,
    jpeg_framing_mode: JpegFramingMode,
}

impl MediaLimits {
    /// Creates validated limits with the given byte budget and default dimension/pixel bounds.
    ///
    /// Rejects `max_bytes == 0` or `max_bytes > MAX_ALLOWED_MEDIA_BYTES`.
    /// By default, strict JPEG framing uses [`JpegFramingMode::RequireSos`].
    pub const fn try_new(max_bytes: usize) -> Result<Self, MediaValidationError> {
        if max_bytes == 0 || max_bytes > MAX_ALLOWED_MEDIA_BYTES {
            return Err(MediaValidationError::InvalidLimits);
        }
        Ok(Self {
            max_bytes,
            max_dimension: DEFAULT_MAX_IMAGE_DIMENSION,
            max_pixels: DEFAULT_MAX_IMAGE_PIXELS,
            jpeg_framing_mode: JpegFramingMode::RequireSos,
        })
    }

    /// Overrides the maximum permitted width or height in pixels within `1..=MAX_ALLOWED_IMAGE_DIMENSION`.
    pub const fn try_with_max_dimension(
        mut self,
        max_dimension: u32,
    ) -> Result<Self, MediaValidationError> {
        if max_dimension == 0 || max_dimension > MAX_ALLOWED_IMAGE_DIMENSION {
            return Err(MediaValidationError::InvalidLimits);
        }
        self.max_dimension = max_dimension;
        Ok(self)
    }

    /// Overrides the maximum permitted total pixel count (`width * height`) within `1..=MAX_ALLOWED_IMAGE_PIXELS`.
    pub const fn try_with_max_pixels(
        mut self,
        max_pixels: u64,
    ) -> Result<Self, MediaValidationError> {
        if max_pixels == 0 || max_pixels > MAX_ALLOWED_IMAGE_PIXELS {
            return Err(MediaValidationError::InvalidLimits);
        }
        self.max_pixels = max_pixels;
        Ok(self)
    }

    /// Configures the explicit [`JpegFramingMode`] (defaults to [`JpegFramingMode::RequireSos`]).
    pub const fn with_jpeg_framing_mode(mut self, jpeg_framing_mode: JpegFramingMode) -> Self {
        self.jpeg_framing_mode = jpeg_framing_mode;
        self
    }

    /// Maximum permitted payload size in bytes.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Maximum permitted width or height in pixels.
    pub const fn max_dimension(&self) -> u32 {
        self.max_dimension
    }

    /// Maximum permitted total pixel count (`width * height`).
    pub const fn max_pixels(&self) -> u64 {
        self.max_pixels
    }

    /// Returns the configured [`JpegFramingMode`].
    pub const fn jpeg_framing_mode(&self) -> JpegFramingMode {
        self.jpeg_framing_mode
    }

    /// Whether JPEG framing requires an `SOS` (`0xFF 0xDA`) marker before `EOI`.
    pub const fn require_jpeg_sos(&self) -> bool {
        matches!(self.jpeg_framing_mode, JpegFramingMode::RequireSos)
    }

    pub(crate) fn check_payload_size(&self, bytes: &[u8]) -> Result<(), MediaValidationError> {
        if bytes.is_empty() {
            return Err(MediaValidationError::EmptyPayload);
        }
        if bytes.len() > self.max_bytes {
            return Err(MediaValidationError::PayloadTooLarge {
                actual: bytes.len(),
                max: self.max_bytes,
            });
        }
        Ok(())
    }

    pub(crate) fn check_dimensions(
        self,
        width: u32,
        height: u32,
    ) -> Result<(), MediaValidationError> {
        let total_pixels = u64::from(width)
            .checked_mul(u64::from(height))
            .ok_or(MediaValidationError::ImageDimensionsExceeded)?;
        if width > self.max_dimension
            || height > self.max_dimension
            || total_pixels > self.max_pixels
        {
            return Err(MediaValidationError::ImageDimensionsExceeded);
        }
        Ok(())
    }
    pub(crate) const fn default_const() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_MEDIA_BYTES,
            max_dimension: DEFAULT_MAX_IMAGE_DIMENSION,
            max_pixels: DEFAULT_MAX_IMAGE_PIXELS,
            jpeg_framing_mode: JpegFramingMode::RequireSos,
        }
    }
}

impl Default for MediaLimits {
    fn default() -> Self {
        Self::default_const()
    }
}

/// Validated ASCII filename safe against path traversal, dotfiles, and control bytes.
///
/// The inner `&'a str` is private so callers can only construct a `SafeFilename` via [`Self::parse`].
///
/// ```compile_fail,E0423
/// use media_primitives::SafeFilename;
///
/// let _forged = SafeFilename("../etc/passwd");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SafeFilename<'a>(&'a str);

impl<'a> SafeFilename<'a> {
    /// Validates `filename` against length (`<= MAX_FILENAME_LEN`), ASCII allowlist
    /// (`[A-Za-z0-9._-]`), leading dots, path separators, and `..` traversal sequences.
    pub fn parse(filename: &'a str) -> Result<Self, MediaValidationError> {
        if filename.is_empty()
            || filename.len() > MAX_FILENAME_LEN
            || filename.starts_with('.')
            || filename.contains("..")
            || filename.contains('/')
            || filename.contains('\\')
        {
            return Err(MediaValidationError::InvalidFilename);
        }
        let valid_chars = filename
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if !valid_chars {
            return Err(MediaValidationError::InvalidFilename);
        }
        Ok(Self(filename))
    }

    /// Returns the validated filename slice.
    pub const fn as_str(&self) -> &'a str {
        self.0
    }
}

impl AsRef<str> for SafeFilename<'_> {
    fn as_ref(&self) -> &str {
        self.0
    }
}

/// Private-field witness proving a media upload passed filename, size, framing,
/// dimension, and polyglot checks.
///
/// ```compile_fail,E0451
/// use media_primitives::{MediaFormat, MediaLimits, SafeFilename, ValidatedMedia};
///
/// let filename = SafeFilename::parse("avatar.png").unwrap();
/// let _forged = ValidatedMedia {
///     filename,
///     format: MediaFormat::Png,
///     bytes: b"<svg onload=alert(1)>",
///     dimensions: None,
///     limits: MediaLimits::default(),
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedMedia<'a> {
    filename: SafeFilename<'a>,
    format: MediaFormat,
    bytes: &'a [u8],
    dimensions: Option<(u32, u32)>,
    limits: MediaLimits,
}

impl<'a> ValidatedMedia<'a> {
    /// Returns the validated [`SafeFilename`].
    pub const fn filename(&self) -> SafeFilename<'a> {
        self.filename
    }

    /// Returns the verified [`MediaFormat`].
    pub const fn format(&self) -> MediaFormat {
        self.format
    }

    /// Returns the validated raw payload bytes.
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Returns verified `(width, height)` for image formats, or `None` for PDFs.
    pub const fn dimensions(&self) -> Option<(u32, u32)> {
        self.dimensions
    }

    /// Returns the [`MediaLimits`] enforced when this witness was constructed.
    pub const fn limits(&self) -> MediaLimits {
        self.limits
    }

    /// Strips metadata from this validated media payload under the exact [`MediaLimits`]
    /// captured when this witness was validated.
    pub fn strip_metadata(&self) -> Result<Vec<u8>, MediaValidationError> {
        strip_image_metadata_with_limits(self.format, self.bytes, self.limits)
    }
}

/// Zero-allocation typed errors produced by media validation and metadata stripping.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum MediaValidationError {
    #[error("media resource or dimension limits are zero or exceed safety ceilings")]
    InvalidLimits,
    #[error("uploaded media payload must not be empty")]
    EmptyPayload,
    #[error("uploaded media exceeds size limit ({actual} > {max} bytes)")]
    PayloadTooLarge { actual: usize, max: usize },
    #[error("invalid or unsafe filename")]
    InvalidFilename,
    #[error("unrecognized or unsupported media format")]
    UnsupportedFormat,
    #[error("detected media format '{}' is not permitted by policy", detected.as_mime())]
    DisallowedFormat { detected: MediaFormat },
    #[error(
        "declared Content-Type does not match detected media format '{}'",
        detected.as_mime()
    )]
    ContentTypeMismatch { detected: MediaFormat },
    #[error("malformed PNG container framing or invalid CRC-32")]
    MalformedPng,
    #[error("malformed JPEG container framing")]
    MalformedJpeg,
    #[error("malformed WebP RIFF container framing")]
    MalformedWebp,
    #[error("malformed PDF container framing")]
    MalformedPdf,
    #[error("image dimensions exceed maximum allowed pixel budget (Pixel Flood)")]
    ImageDimensionsExceeded,
    #[error("uploaded media contains disallowed HTML/SVG/script polyglot signature")]
    PolyglotRejected,
}

/// Validates raw media bytes (without a filename) against `allowed` formats and `limits`.
///
/// Enforces non-empty bounded size, magic-byte detection, allowlist membership, strict
/// binary container framing (including PDF header, body, `startxref`, and `%%EOF`),
/// pixel-flood dimension bounds, and zero-allocation HTML/SVG polyglot rejection across
/// all allowed formats.
pub fn validate_payload(
    bytes: &[u8],
    allowed: &[MediaFormat],
    limits: MediaLimits,
) -> Result<(MediaFormat, Option<(u32, u32)>), MediaValidationError> {
    limits.check_payload_size(bytes)?;

    let format =
        MediaFormat::sniff_magic_bytes(bytes).ok_or(MediaValidationError::UnsupportedFormat)?;
    if !allowed.contains(&format) {
        return Err(MediaValidationError::DisallowedFormat { detected: format });
    }

    let dimensions = match format {
        MediaFormat::Png => Some(png::validate_png_framing(bytes, limits)?),
        MediaFormat::Jpeg => Some(jpeg::validate_jpeg_framing(bytes, limits)?),
        MediaFormat::Webp => Some(webp::validate_webp_framing(bytes, limits)?),
        MediaFormat::Pdf => {
            pdf::validate_pdf_framing(bytes, limits)?;
            None
        }
    };

    if contains_html_polyglot(bytes) {
        return Err(MediaValidationError::PolyglotRejected);
    }

    Ok((format, dimensions))
}

/// Full upload validation pipeline returning a private-field [`ValidatedMedia`] witness.
///
/// Enforces:
/// 1. Non-empty payload within `limits.max_bytes()`.
/// 2. [`SafeFilename::parse`] against path traversal and control bytes.
/// 3. Magic-byte detection and `allowed` format allowlist.
/// 4. Optional `declared_content_type` base MIME parity.
/// 5. Strict container framing (PNG, JPEG, WebP, and PDF), pixel-flood dimension bounds,
///    and zero-allocation HTML/SVG polyglot rejection across all allowed formats.
pub fn validate_media<'a>(
    filename: &'a str,
    declared_content_type: Option<&str>,
    bytes: &'a [u8],
    allowed: &[MediaFormat],
    limits: MediaLimits,
) -> Result<ValidatedMedia<'a>, MediaValidationError> {
    limits.check_payload_size(bytes)?;

    let safe_filename = SafeFilename::parse(filename)?;
    let format =
        MediaFormat::sniff_magic_bytes(bytes).ok_or(MediaValidationError::UnsupportedFormat)?;
    if !allowed.contains(&format) {
        return Err(MediaValidationError::DisallowedFormat { detected: format });
    }

    if let Some(declared) = declared_content_type {
        let base_mime = declared.split(';').next().map(str::trim).unwrap_or("");
        if !base_mime.eq_ignore_ascii_case(format.as_mime()) {
            return Err(MediaValidationError::ContentTypeMismatch { detected: format });
        }
    }

    let dimensions = match format {
        MediaFormat::Png => Some(png::validate_png_framing(bytes, limits)?),
        MediaFormat::Jpeg => Some(jpeg::validate_jpeg_framing(bytes, limits)?),
        MediaFormat::Webp => Some(webp::validate_webp_framing(bytes, limits)?),
        MediaFormat::Pdf => {
            pdf::validate_pdf_framing(bytes, limits)?;
            None
        }
    };

    if contains_html_polyglot(bytes) {
        return Err(MediaValidationError::PolyglotRejected);
    }

    Ok(ValidatedMedia {
        filename: safe_filename,
        format,
        bytes,
        dimensions,
        limits,
    })
}

/// Strips metadata segments/chunks from PNG, JPEG, or WebP after strict framing and dimension
/// validation. Rejects PDF and any malformed or pixel-flood image before allocating output.
pub fn strip_image_metadata(
    format: MediaFormat,
    bytes: &[u8],
) -> Result<Vec<u8>, MediaValidationError> {
    strip_image_metadata_with_limits(format, bytes, MediaLimits::default())
}

/// Like [`strip_image_metadata`], with explicit [`MediaLimits`].
pub fn strip_image_metadata_with_limits(
    format: MediaFormat,
    bytes: &[u8],
    limits: MediaLimits,
) -> Result<Vec<u8>, MediaValidationError> {
    limits.check_payload_size(bytes)?;
    match format {
        MediaFormat::Png => png::strip_png_metadata(bytes, limits),
        MediaFormat::Jpeg => jpeg::strip_jpeg_metadata(bytes, limits),
        MediaFormat::Webp => webp::strip_webp_metadata_with_limits(bytes, limits),
        MediaFormat::Pdf => Err(MediaValidationError::UnsupportedFormat),
    }
}
