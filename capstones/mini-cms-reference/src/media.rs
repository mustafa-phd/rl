//! Stage 4: Safe media upload pipeline — bounded size check, magic-bytes sniffing,
//! filename validation against Path Traversal, JPEG/PNG/WebP EXIF/metadata stripping,
//! random CSPRNG storage keys, isolated disk storage, and safe serving headers.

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

/// Validated, configurable media upload policy (private fields enforce invariants).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaPolicy {
    max_bytes: usize,
    allowed_mimes: Vec<AllowedImageMime>,
}

impl MediaPolicy {
    /// Constructs a validated `MediaPolicy`, rejecting zero byte limits or empty MIME allowlists.
    pub fn try_new(
        max_bytes: usize,
        allowed_mimes: Vec<AllowedImageMime>,
    ) -> Result<Self, CmsError> {
        if max_bytes == 0 {
            return Err(CmsError::BadRequest(
                "media max_bytes must be greater than zero".to_string(),
            ));
        }
        if allowed_mimes.is_empty() {
            return Err(CmsError::BadRequest(
                "media allowed_mimes must not be empty".to_string(),
            ));
        }
        Ok(Self {
            max_bytes,
            allowed_mimes,
        })
    }

    /// Returns the maximum permitted payload size in bytes.
    pub const fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// Returns the allowlisted image MIME types.
    pub fn allowed_mimes(&self) -> &[AllowedImageMime] {
        &self.allowed_mimes
    }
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
///
/// All fields are private so callers cannot forge an unvalidated `PreparedMedia`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMedia {
    original_filename: String,
    storage_key: String,
    mime: AllowedImageMime,
    cleaned_bytes: Vec<u8>,
    sha256_hex: String,
}

impl PreparedMedia {
    pub fn original_filename(&self) -> &str {
        &self.original_filename
    }

    pub fn storage_key(&self) -> &str {
        &self.storage_key
    }

    pub const fn mime(&self) -> AllowedImageMime {
        self.mime
    }

    pub fn cleaned_bytes(&self) -> &[u8] {
        &self.cleaned_bytes
    }

    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }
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

/// Strips EXIF / text / ICC metadata segments from JPEG (`APP1`/`APP2`/`APP13`/`COM`),
/// PNG (`eXIf`/`tEXt`/`zTXt`/`iTXt`), and WebP (`EXIF`/`XMP `/`ICCP` + `VP8X` flags).
pub fn strip_image_metadata(mime: AllowedImageMime, bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    match mime {
        AllowedImageMime::Jpeg => strip_jpeg_metadata(bytes),
        AllowedImageMime::Png => strip_png_metadata(bytes),
        AllowedImageMime::Webp => strip_webp_metadata(bytes),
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
            out.extend_from_slice(&bytes[i..]);
            break;
        }
        let mut marker_idx = i + 1;
        while marker_idx < bytes.len() && bytes[marker_idx] == 0xFF {
            marker_idx += 1;
        }
        if marker_idx >= bytes.len() {
            break;
        }
        let marker = bytes[marker_idx];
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

/// Pure-Rust WebP RIFF metadata stripper: removes `EXIF`, `XMP `, and `ICCP` chunks,
/// clears the corresponding `VP8X` header bits (`ICCP=0x20`, `EXIF=0x08`, `XMP=0x04`),
/// rewrites the RIFF payload size, and rejects malformed/truncated containers.
pub fn strip_webp_metadata(bytes: &[u8]) -> Result<Vec<u8>, CmsError> {
    const VP8X_METADATA_MASK: u8 = 0x20 | 0x08 | 0x04;
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return Err(CmsError::UnsupportedMediaType(
            "malformed WebP RIFF header".to_string(),
        ));
    }
    let declared_riff_size = u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
    if declared_riff_size < 4 {
        return Err(CmsError::UnsupportedMediaType(
            "invalid WebP RIFF payload size".to_string(),
        ));
    }
    let expected_total = 8usize
        .checked_add(declared_riff_size)
        .ok_or_else(|| CmsError::UnsupportedMediaType("WebP RIFF size overflow".to_string()))?;
    if expected_total != bytes.len() {
        return Err(CmsError::UnsupportedMediaType(
            "WebP RIFF size does not match payload length".to_string(),
        ));
    }

    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[0..12]);

    let mut offset = 12usize;
    let mut kept_chunks = 0usize;
    while offset < bytes.len() {
        if bytes.len() - offset < 8 {
            return Err(CmsError::UnsupportedMediaType(
                "truncated WebP chunk header".to_string(),
            ));
        }
        let fourcc = &bytes[offset..offset + 4];
        let chunk_size = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]) as usize;
        let padded_size = chunk_size.checked_add(chunk_size & 1).ok_or_else(|| {
            CmsError::UnsupportedMediaType("WebP chunk size overflow".to_string())
        })?;
        let chunk_end = offset
            .checked_add(8)
            .and_then(|v| v.checked_add(padded_size))
            .ok_or_else(|| {
                CmsError::UnsupportedMediaType("WebP chunk offset overflow".to_string())
            })?;
        if chunk_end > bytes.len() {
            return Err(CmsError::UnsupportedMediaType(
                "truncated WebP chunk payload".to_string(),
            ));
        }

        let is_metadata = matches!(fourcc, b"EXIF" | b"XMP " | b"ICCP");
        if !is_metadata {
            if fourcc == b"VP8X" {
                if chunk_size < 10 {
                    return Err(CmsError::UnsupportedMediaType(
                        "malformed WebP VP8X chunk".to_string(),
                    ));
                }
                let start_idx = out.len();
                out.extend_from_slice(&bytes[offset..chunk_end]);
                out[start_idx + 8] &= !VP8X_METADATA_MASK;
            } else {
                out.extend_from_slice(&bytes[offset..chunk_end]);
            }
            kept_chunks += 1;
        }
        offset = chunk_end;
    }

    if kept_chunks == 0 {
        return Err(CmsError::UnsupportedMediaType(
            "WebP container has no image bitstream chunks".to_string(),
        ));
    }

    let new_riff_size = u32::try_from(out.len() - 8).map_err(|_| {
        CmsError::UnsupportedMediaType("WebP output exceeds RIFF u32 limit".to_string())
    })?;
    out[4..8].copy_from_slice(&new_riff_size.to_le_bytes());
    Ok(out)
}

/// Full Stage 4 validation pipeline:
/// 1. Rejects empty or oversized payloads.
/// 2. Sanitizes the original filename against Path Traversal.
/// 3. Sniffs real Magic Bytes and checks the allowlist (rejects SVG/HTML/disguised files).
/// 4. Verifies declared `Content-Type` (if supplied) matches the sniffed format.
/// 5. Strips EXIF/text/XMP/ICCP metadata and assigns an isolated CSPRNG storage key.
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
    if raw_bytes.len() > policy.max_bytes() {
        return Err(CmsError::PayloadTooLarge {
            actual: raw_bytes.len(),
            max: policy.max_bytes(),
        });
    }

    let safe_filename = validate_filename(original_filename)?;
    let detected = AllowedImageMime::sniff_magic_bytes(raw_bytes).ok_or_else(|| {
        CmsError::UnsupportedMediaType(
            "unrecognized or disallowed file format (magic bytes mismatch)".to_string(),
        )
    })?;

    if !policy.allowed_mimes().contains(&detected) {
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

    /// Atomically writes validated [`PreparedMedia`] bytes under its generated storage key.
    ///
    /// Writes to a unique sibling temporary file inside `self.root_dir`, flushes and calls
    /// `sync_all()` on the file, atomically renames it into place, and calls `sync_all()` on
    /// the parent directory. Any error before the rename completes cleans up the temporary file.
    pub async fn save(&self, prepared: &PreparedMedia) -> Result<PathBuf, CmsError> {
        use tokio::io::AsyncWriteExt;

        let path = self.resolve_safe_path(prepared.storage_key())?;
        let tmp_path = self.unique_temp_path(prepared.storage_key())?;

        let mut file = tokio::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .await?;

        let write_result: Result<(), std::io::Error> = async {
            file.write_all(prepared.cleaned_bytes()).await?;
            file.flush().await?;
            file.sync_all().await
        }
        .await;
        drop(file);

        if let Err(err) = write_result {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(CmsError::Io(err));
        }

        if let Err(err) = tokio::fs::rename(&tmp_path, &path).await {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(CmsError::Io(err));
        }

        sync_parent_dir(&self.root_dir).await?;
        Ok(path)
    }

    fn unique_temp_path(&self, storage_key: &str) -> Result<PathBuf, CmsError> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce)
            .map_err(|err| CmsError::Internal(format!("OS CSPRNG unavailable: {err}")))?;
        let mut name = String::with_capacity(1 + storage_key.len() + 1 + 16 + 4);
        name.push('.');
        name.push_str(storage_key);
        name.push('.');
        for b in nonce {
            use std::fmt::Write;
            let _ = write!(&mut name, "{b:02x}");
        }
        name.push_str(".tmp");
        Ok(self.root_dir.join(name))
    }

    /// Reads stored media bytes by `storage_key`, bounded by [`DEFAULT_MAX_MEDIA_BYTES`].
    pub async fn read(&self, storage_key: &str) -> Result<Vec<u8>, CmsError> {
        self.read_bounded(storage_key, DEFAULT_MAX_MEDIA_BYTES)
            .await
    }

    /// Reads stored media bytes by `storage_key` while strictly enforcing `max_bytes`.
    ///
    /// Checks file metadata before allocating and caps the stream with
    /// `AsyncReadExt::take(max_bytes + 1)` so an oversized or growing file on disk
    /// is never buffered past `max_bytes + 1`.
    pub async fn read_bounded(
        &self,
        storage_key: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, CmsError> {
        use tokio::io::AsyncReadExt;

        let path = self.resolve_safe_path(storage_key)?;
        let file = tokio::fs::File::open(&path).await.map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                CmsError::NotFound
            } else {
                CmsError::Io(err)
            }
        })?;
        let meta = file.metadata().await?;
        let declared_len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if declared_len > max_bytes {
            return Err(CmsError::PayloadTooLarge {
                actual: declared_len,
                max: max_bytes,
            });
        }

        let limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut buf = Vec::with_capacity(declared_len);
        file.take(limit).read_to_end(&mut buf).await?;
        if buf.len() > max_bytes {
            return Err(CmsError::PayloadTooLarge {
                actual: buf.len(),
                max: max_bytes,
            });
        }
        Ok(buf)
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

#[cfg(unix)]
async fn sync_parent_dir(dir: &Path) -> Result<(), CmsError> {
    tokio::fs::File::open(dir).await?.sync_all().await?;
    Ok(())
}

#[cfg(not(unix))]
async fn sync_parent_dir(_dir: &Path) -> Result<(), CmsError> {
    Ok(())
}

/// Security headers applied whenever serving uploaded media assets.
pub const MEDIA_CSP_HEADER: &str = "default-src 'none'; sandbox";
pub const MEDIA_NOSNIFF_HEADER: &str = "nosniff";
