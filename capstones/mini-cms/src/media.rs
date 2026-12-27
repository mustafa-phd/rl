//! Stage 4: Safe media upload pipeline — bounded size check, magic-bytes sniffing,
//! filename validation against Path Traversal, EXIF/metadata stripping, random CSPRNG
//! storage keys, isolated disk storage, and safe serving headers.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::CmsError;

/// Default maximum image upload size (5 MiB).
pub const DEFAULT_MAX_MEDIA_BYTES: usize = 5 * 1024 * 1024;

/// Maximum permitted length for the original filename metadata.
pub const MAX_FILENAME_LEN: usize = 128;

/// Allowlisted image formats detected strictly via Magic Bytes (SVG/HTML explicitly rejected).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AllowedImageMime {
    Png,
    Jpeg,
    Webp,
}

impl AllowedImageMime {
    /// Canonical MIME type string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
            Self::Webp => "image/webp",
        }
    }

    /// Canonical file extension for isolated storage keys.
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpg",
            Self::Webp => "webp",
        }
    }

    /// Sniffs the real file format from leading Magic Bytes (never trusts extension or header).
    pub fn sniff_magic_bytes(data: &[u8]) -> Option<Self> {
        if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            Some(Self::Png)
        } else if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
            Some(Self::Jpeg)
        } else if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
            Some(Self::Webp)
        } else {
            None
        }
    }
}

/// Configurable media upload policy.
#[derive(Debug, Clone)]
pub struct MediaPolicy {
    pub max_bytes: usize,
    pub allowed_mimes: Vec<AllowedImageMime>,
}

impl Default for MediaPolicy {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_MEDIA_BYTES,
            allowed_mimes: vec![
                AllowedImageMime::Png,
                AllowedImageMime::Jpeg,
                AllowedImageMime::Webp,
            ],
        }
    }
}

/// Validated, metadata-stripped media payload ready to persist under a random storage key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMedia {
    pub original_filename: String,
    pub storage_key: String,
    pub mime: AllowedImageMime,
    pub cleaned_bytes: Vec<u8>,
    pub sha256_hex: String,
}

/// Validates an original filename against Path Traversal, hidden dotfiles, and control characters.
pub fn validate_filename(filename: &str) -> Result<&str, CmsError> {
    if filename.is_empty()
        || filename.len() > MAX_FILENAME_LEN
        || filename.starts_with('.')
        || filename.contains("..")
        || filename.contains('/')
        || filename.contains('\\')
    {
        return Err(CmsError::BadRequest(
            "invalid or unsafe filename".to_string(),
        ));
    }
    let valid_chars = filename
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !valid_chars {
        return Err(CmsError::BadRequest(
            "filename contains disallowed characters".to_string(),
        ));
    }
    Ok(filename)
}

/// Strips EXIF / text metadata segments from JPEG (`APP1`/`APP2`/`COM`) and PNG
/// (`eXIf`/`tEXt`/`zTXt`/`iTXt`) payloads to prevent leaking GPS coordinates or camera metadata.
pub fn strip_image_metadata(mime: AllowedImageMime, bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    match mime {
        AllowedImageMime::Jpeg => strip_jpeg_metadata(bytes),
        AllowedImageMime::Png => strip_png_metadata(bytes),
        AllowedImageMime::Webp => Ok(bytes.to_vec()),
    }
}

fn strip_jpeg_metadata(bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return Err(CmsError::UnsupportedMediaType(
            "malformed JPEG header".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[0..2]); // SOI
    let mut i = 2;
    while i < bytes.len() {
        if bytes[i] != 0xFF {
            // Remaining entropy-coded scan data
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        // Skip fill 0xFF bytes
        let mut marker_idx = i + 1;
        while marker_idx < bytes.len() && bytes[marker_idx] == 0xFF {
            marker_idx += 1;
        }
        if marker_idx >= bytes.len() {
            break;
        }
        let marker = bytes[marker_idx];
        // Standalone markers: EOI (0xD9), RST0..RST7 (0xD0..0xD7), TEM (0x01)
        if marker == 0xD9 {
            out.push(0xFF);
            out.push(0xD9);
            break;
        }
        if (0xD0..=0xD7).contains(&marker) || marker == 0x01 {
            out.push(0xFF);
            out.push(marker);
            i = marker_idx + 1;
            continue;
        }
        // SOS (0xDA): copy header + rest of image verbatim
        if marker == 0xDA {
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        if marker_idx + 2 >= bytes.len() {
            return Err(CmsError::UnsupportedMediaType(
                "truncated JPEG segment".to_string(),
            ));
        }
        let seg_len = u16::from_be_bytes([bytes[marker_idx + 1], bytes[marker_idx + 2]]) as usize;
        if seg_len < 2 || marker_idx + 1 + seg_len > bytes.len() {
            return Err(CmsError::UnsupportedMediaType(
                "invalid JPEG segment length".to_string(),
            ));
        }
        let seg_end = marker_idx + 1 + seg_len;
        // Strip APP1 (EXIF/XMP: 0xE1), APP2 (ICC/EXIF: 0xE2), APP13 (IPTC: 0xED), and COM (0xFE)
        let is_metadata = matches!(marker, 0xE1 | 0xE2 | 0xED | 0xFE);
        if !is_metadata {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&bytes[marker_idx + 1..seg_end]);
        }
        i = seg_end;
    }
    Ok(out)
}

fn strip_png_metadata(bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 8 || &bytes[0..8] != PNG_SIG {
        return Err(CmsError::UnsupportedMediaType(
            "malformed PNG signature".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(PNG_SIG);
    let mut i = 8;
    while i + 12 <= bytes.len() {
        let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        let chunk_type = &bytes[i + 4..i + 8];
        let chunk_total = 12usize
            .checked_add(len)
            .ok_or_else(|| CmsError::UnsupportedMediaType("PNG chunk overflow".to_string()))?;
        if i + chunk_total > bytes.len() {
            return Err(CmsError::UnsupportedMediaType(
                "truncated PNG chunk".to_string(),
            ));
        }
        let is_metadata = matches!(chunk_type, b"eXIf" | b"tEXt" | b"zTXt" | b"iTXt");
        if !is_metadata {
            out.extend_from_slice(&bytes[i..i + chunk_total]);
        }
        i += chunk_total;
        if chunk_type == b"IEND" {
            break;
        }
    }
    Ok(out)
}

/// Full Stage 4 validation pipeline:
/// 1. Rejects empty or oversized payloads.
/// 2. Sanitizes the original filename against Path Traversal.
/// 3. Sniffs real Magic Bytes and checks the allowlist (rejects SVG/HTML/disguised files).
/// 4. Verifies declared `Content-Type` (if supplied) matches the sniffed format.
/// 5. Strips EXIF/text metadata and assigns an isolated CSPRNG storage key.
pub fn validate_and_prepare_media(
    original_filename: &str,
    declared_content_type: Option<&str>,
    raw_bytes: &[u8],
    policy: &MediaPolicy,
) -> Result<PreparedMedia, CmsError> {
    if raw_bytes.is_empty() {
        return Err(CmsError::BadRequest(
            "uploaded file must not be empty".to_string(),
        ));
    }
    if raw_bytes.len() > policy.max_bytes {
        return Err(CmsError::PayloadTooLarge {
            actual: raw_bytes.len(),
            max: policy.max_bytes,
        });
    }

    let safe_filename = validate_filename(original_filename)?;
    let detected = AllowedImageMime::sniff_magic_bytes(raw_bytes).ok_or_else(|| {
        CmsError::UnsupportedMediaType(
            "unrecognized or disallowed file format (magic bytes mismatch)".to_string(),
        )
    })?;

    if !policy.allowed_mimes.contains(&detected) {
        return Err(CmsError::UnsupportedMediaType(format!(
            "MIME type '{}' is not allowed",
            detected.as_str()
        )));
    }

    if let Some(declared) = declared_content_type {
        let base_mime = declared.split(';').next().map(str::trim).unwrap_or("");
        if !base_mime.eq_ignore_ascii_case(detected.as_str()) {
            return Err(CmsError::UnsupportedMediaType(format!(
                "declared Content-Type does not match sniffed '{}'",
                detected.as_str()
            )));
        }
    }

    let cleaned_bytes = strip_image_metadata(detected, raw_bytes)?;
    let storage_key = generate_storage_key(detected)?;
    let sha256_hex = sha256_hex(&cleaned_bytes);

    Ok(PreparedMedia {
        original_filename: safe_filename.to_string(),
        storage_key,
        mime: detected,
        cleaned_bytes,
        sha256_hex,
    })
}

fn generate_storage_key(mime: AllowedImageMime) -> Result<String, CmsError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
    let mut out = String::with_capacity(32 + 1 + mime.extension().len());
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out.push('.');
    out.push_str(mime.extension());
    Ok(out)
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// Isolated on-disk media storage that never constructs paths from user-supplied filenames.
#[derive(Debug, Clone)]
pub struct MediaStorage {
    root_dir: PathBuf,
}

impl MediaStorage {
    /// Initializes isolated storage rooted at `root_dir` (creating the directory if absent).
    pub fn new(root_dir: impl Into<PathBuf>) -> Result<Self, CmsError> {
        let root_dir = root_dir.into();
        std::fs::create_dir_all(&root_dir)?;
        let canonical = std::fs::canonicalize(&root_dir)?;
        Ok(Self {
            root_dir: canonical,
        })
    }

    /// Writes validated bytes under the generated `storage_key` after verifying strict key safety.
    pub async fn save(&self, storage_key: &str, bytes: &[u8]) -> Result<PathBuf, CmsError> {
        let path = self.resolve_safe_path(storage_key)?;
        tokio::fs::write(&path, bytes).await?;
        Ok(path)
    }

    /// Reads stored media bytes by `storage_key`.
    pub async fn read(&self, storage_key: &str) -> Result<Vec<u8>, CmsError> {
        let path = self.resolve_safe_path(storage_key)?;
        tokio::fs::read(&path).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                CmsError::NotFound
            } else {
                CmsError::Io(err)
            }
        })
    }

    /// Resolves `storage_key` strictly inside `self.root_dir` (rejecting any path separators or `..`).
    pub fn resolve_safe_path(&self, storage_key: &str) -> Result<PathBuf, CmsError> {
        validate_filename(storage_key)?;
        let candidate = self.root_dir.join(storage_key);
        if candidate.parent() != Some(self.root_dir.as_path()) {
            return Err(CmsError::BadRequest(
                "storage key escaped media root".to_string(),
            ));
        }
        Ok(candidate)
    }

    /// Returns the canonical media storage root directory.
    pub fn root_dir(&self) -> &Path {
        &self.root_dir
    }
}

/// Security headers applied whenever serving uploaded media assets.
pub const MEDIA_CSP_HEADER: &str = "default-src 'none'; sandbox";
pub const MEDIA_NOSNIFF_HEADER: &str = "nosniff";
