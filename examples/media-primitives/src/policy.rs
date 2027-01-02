//! Validated media upload policy combining [`MediaLimits`] with an allowlist of [`MediaFormat`]s.

use crate::{
    MediaFormat, MediaLimits, MediaValidationError, ValidatedMedia, validate_media,
    validate_payload,
};

/// Canonical image-only format allowlist (PNG, JPEG, WebP — SVG/HTML/PDF excluded).
pub const IMAGE_FORMATS: &[MediaFormat] = &[MediaFormat::Png, MediaFormat::Jpeg, MediaFormat::Webp];

/// Validated, zero-allocation media upload policy pairing [`MediaLimits`] with a non-empty
/// deduplicated allowlist of [`MediaFormat`]s.
///
/// All fields are private so callers cannot forge empty allowlists or unbounded limits:
///
/// ```compile_fail,E0451
/// use media_primitives::{MediaFormat, MediaLimits, MediaPolicy};
///
/// let _forged = MediaPolicy {
///     limits: MediaLimits::default(),
///     allowed: [MediaFormat::Png; 4],
///     allowed_len: 0,
/// };
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MediaPolicy {
    limits: MediaLimits,
    allowed: [MediaFormat; 4],
    allowed_len: usize,
}

impl MediaPolicy {
    /// Constructs a validated policy with `max_bytes` and a non-empty list of allowed formats.
    pub fn try_new(
        max_bytes: usize,
        allowed_formats: impl AsRef<[MediaFormat]>,
    ) -> Result<Self, MediaValidationError> {
        let limits = MediaLimits::try_new(max_bytes)?;
        Self::try_with_limits(limits, allowed_formats)
    }

    /// Constructs a validated policy from explicit [`MediaLimits`] and a non-empty allowlist.
    pub fn try_with_limits(
        limits: MediaLimits,
        allowed_formats: impl AsRef<[MediaFormat]>,
    ) -> Result<Self, MediaValidationError> {
        let formats = allowed_formats.as_ref();
        if formats.is_empty() {
            return Err(MediaValidationError::InvalidLimits);
        }
        let mut allowed = [MediaFormat::Png; 4];
        let mut allowed_len = 0usize;
        for &format in formats {
            if !allowed
                .get(..allowed_len)
                .is_some_and(|seen| seen.contains(&format))
                && let Some(slot) = allowed.get_mut(allowed_len)
            {
                *slot = format;
                allowed_len += 1;
            }
        }
        Ok(Self {
            limits,
            allowed,
            allowed_len,
        })
    }

    /// Constructs an image-only policy (`PNG`, `JPEG`, `WebP`) with the given `max_bytes` budget.
    pub fn try_images_only(max_bytes: usize) -> Result<Self, MediaValidationError> {
        Self::try_new(max_bytes, IMAGE_FORMATS)
    }

    /// Constructs an image-only policy restricted to a caller-supplied non-empty subset of image
    /// formats, rejecting non-image formats such as [`MediaFormat::Pdf`].
    pub fn try_images(
        max_bytes: usize,
        allowed_formats: impl AsRef<[MediaFormat]>,
    ) -> Result<Self, MediaValidationError> {
        let formats = allowed_formats.as_ref();
        for &format in formats {
            if !format.is_image() {
                return Err(MediaValidationError::DisallowedFormat { detected: format });
            }
        }
        Self::try_new(max_bytes, formats)
    }

    /// Default image-only upload policy ([`DEFAULT_MAX_MEDIA_BYTES`] = 5 MiB, PNG/JPEG/WebP).
    pub const fn images_default() -> Self {
        Self {
            limits: MediaLimits::default_const(),
            allowed: [
                MediaFormat::Png,
                MediaFormat::Jpeg,
                MediaFormat::Webp,
                MediaFormat::Png,
            ],
            allowed_len: 3,
        }
    }

    /// Returns the enforced [`MediaLimits`].
    pub const fn limits(&self) -> MediaLimits {
        self.limits
    }

    /// Returns the maximum permitted payload size in bytes.
    pub const fn max_bytes(&self) -> usize {
        self.limits.max_bytes()
    }

    /// Returns the deduplicated slice of permitted [`MediaFormat`]s.
    pub fn allowed_formats(&self) -> &[MediaFormat] {
        self.allowed
            .get(..self.allowed_len)
            .unwrap_or(&self.allowed)
    }

    /// Validates an incoming upload against this policy, returning a [`ValidatedMedia`] witness.
    pub fn validate_media<'a>(
        &self,
        filename: &'a str,
        declared_content_type: Option<&str>,
        bytes: &'a [u8],
    ) -> Result<ValidatedMedia<'a>, MediaValidationError> {
        validate_media(
            filename,
            declared_content_type,
            bytes,
            self.allowed_formats(),
            self.limits,
        )
    }

    /// Validates raw payload bytes (without filename) against this policy.
    pub fn validate_payload(
        &self,
        bytes: &[u8],
    ) -> Result<(MediaFormat, Option<(u32, u32)>), MediaValidationError> {
        validate_payload(bytes, self.allowed_formats(), self.limits)
    }
}

impl Default for MediaPolicy {
    fn default() -> Self {
        Self::images_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DEFAULT_MAX_MEDIA_BYTES, MAX_ALLOWED_MEDIA_BYTES};

    #[test]
    fn media_policy_constructors_enforce_limits_and_image_only_invariants() {
        let default_policy = MediaPolicy::default();
        assert_eq!(default_policy.max_bytes(), DEFAULT_MAX_MEDIA_BYTES);
        assert_eq!(default_policy.allowed_formats(), IMAGE_FORMATS);

        let img_only = MediaPolicy::try_images_only(1024 * 1024).unwrap();
        assert_eq!(img_only.max_bytes(), 1024 * 1024);
        assert_eq!(img_only.allowed_formats(), IMAGE_FORMATS);

        assert_eq!(
            MediaPolicy::try_images_only(0),
            Err(MediaValidationError::InvalidLimits)
        );
        assert_eq!(
            MediaPolicy::try_images_only(MAX_ALLOWED_MEDIA_BYTES + 1),
            Err(MediaValidationError::InvalidLimits)
        );
        assert_eq!(
            MediaPolicy::try_new(1024, []),
            Err(MediaValidationError::InvalidLimits)
        );
        assert_eq!(
            MediaPolicy::try_images(1024, [MediaFormat::Png, MediaFormat::Pdf]),
            Err(MediaValidationError::DisallowedFormat {
                detected: MediaFormat::Pdf
            })
        );

        let deduped =
            MediaPolicy::try_new(2048, [MediaFormat::Png, MediaFormat::Png, MediaFormat::Pdf])
                .unwrap();
        assert_eq!(
            deduped.allowed_formats(),
            &[MediaFormat::Png, MediaFormat::Pdf]
        );
    }
}
