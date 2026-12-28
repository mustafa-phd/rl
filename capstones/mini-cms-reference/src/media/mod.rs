//! Stage 4: Safe media upload pipeline — bounded size check, magic-bytes sniffing,
//! filename validation against Path Traversal, JPEG/PNG/WebP EXIF/metadata stripping,
//! random CSPRNG storage keys, isolated disk storage, and safe serving headers.

mod metadata;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};

use crate::error::CmsError;

pub use self::metadata::{strip_image_metadata, strip_webp_metadata};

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

struct TempFileState {
    path: Option<PathBuf>,
    cancelled: bool,
}

/// RAII cleanup guard that removes an uncommitted temporary file on `Drop`
/// (including async task cancellation) unless disarmed after atomic rename.
struct TempFileGuard {
    state: Arc<Mutex<TempFileState>>,
}

impl TempFileGuard {
    fn new(path: PathBuf) -> Self {
        Self {
            state: Arc::new(Mutex::new(TempFileState {
                path: Some(path),
                cancelled: false,
            })),
        }
    }

    fn shared_state(&self) -> Arc<Mutex<TempFileState>> {
        Arc::clone(&self.state)
    }

    fn disarm(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.path = None;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.cancelled = true;
        if let Some(path) = guard.path.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn create_exclusive_temp_file(
    tmp_path: &Path,
    state: &Mutex<TempFileState>,
) -> std::io::Result<std::fs::File> {
    let guard = state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if guard.cancelled {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "media save cancelled before temp file creation",
        ));
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)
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
    /// the parent directory. An RAII [`TempFileGuard`] cleans up the temporary file on any
    /// error or async cancellation before rename completes.
    pub async fn save(&self, prepared: &PreparedMedia) -> Result<PathBuf, CmsError> {
        use tokio::io::AsyncWriteExt;

        let path = self.resolve_safe_path(prepared.storage_key())?;
        let tmp_path = self.unique_temp_path(prepared.storage_key())?;

        let mut tmp_guard = TempFileGuard::new(tmp_path.clone());
        let open_path = tmp_path.clone();
        let state = tmp_guard.shared_state();
        let std_file =
            tokio::task::spawn_blocking(move || create_exclusive_temp_file(&open_path, &state))
                .await
                .map_err(|err| {
                    CmsError::Internal(format!("media temp-file task failed: {err}"))
                })??;
        let mut file = tokio::fs::File::from_std(std_file);

        file.write_all(prepared.cleaned_bytes()).await?;
        file.flush().await?;
        file.sync_all().await?;
        drop(file);

        tokio::fs::rename(&tmp_path, &path).await?;
        tmp_guard.disarm();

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
