//! Stage 4: Safe media upload pipeline — bounded size check, magic-bytes sniffing,
//! filename validation against Path Traversal, JPEG/PNG/WebP EXIF/metadata stripping,
//! random CSPRNG storage keys, isolated disk storage, and safe serving headers.

use std::borrow::Cow;
use std::path::{Path, PathBuf};

pub use media_primitives::{
    DEFAULT_MAX_MEDIA_BYTES, IMAGE_FORMATS, MAX_FILENAME_LEN, MediaFormat, MediaLimits,
    MediaPolicy, MediaValidationError, SafeFilename, ValidatedMedia, strip_image_metadata,
    strip_webp_metadata,
};

use crate::error::CmsError;
use crate::util::{FileCleanupGuard, sha256_hex};

/// Validated, metadata-stripped media payload ready to persist under a random storage key.
///
/// All fields are private so callers cannot forge an unvalidated `PreparedMedia`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedMedia {
    original_filename: String,
    storage_key: String,
    mime: MediaFormat,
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

    pub const fn mime(&self) -> MediaFormat {
        self.mime
    }

    pub fn cleaned_bytes(&self) -> &[u8] {
        &self.cleaned_bytes
    }

    pub fn sha256_hex(&self) -> &str {
        &self.sha256_hex
    }
}

/// Validates an original filename against Path Traversal, hidden dotfiles, and control characters
/// via [`SafeFilename::parse`].
pub fn validate_filename(filename: &str) -> Result<&str, CmsError> {
    Ok(SafeFilename::parse(filename)?.as_str())
}

/// Full Stage 4 validation pipeline delegating directly to `media-primitives`:
/// 1. Rejects empty or oversized payloads.
/// 2. Sanitizes the original filename against Path Traversal.
/// 3. Sniffs real Magic Bytes, checks the allowlist, and verifies declared `Content-Type`.
/// 4. Enforces strict PNG/JPEG/WebP container framing, pixel-flood dimension bounds, and
///    zero-allocation HTML/SVG polyglot rejection.
/// 5. Strips EXIF/text/XMP/ICCP metadata and assigns an isolated CSPRNG storage key.
pub fn validate_and_prepare_media(
    original_filename: &str,
    declared_content_type: Option<&str>,
    raw_bytes: &[u8],
    policy: &MediaPolicy,
) -> Result<PreparedMedia, CmsError> {
    let validated = policy.validate_media(original_filename, declared_content_type, raw_bytes)?;
    let detected = validated.format();
    if !IMAGE_FORMATS.contains(&detected) {
        return Err(MediaValidationError::DisallowedFormat { detected }.into());
    }
    let cleaned_bytes = validated.strip_metadata()?;
    let storage_key = generate_storage_key(detected)?;
    let sha256_hex = sha256_hex(&cleaned_bytes);

    Ok(PreparedMedia {
        original_filename: validated.filename().as_str().to_string(),
        storage_key,
        mime: detected,
        cleaned_bytes,
        sha256_hex,
    })
}

fn generate_storage_key(format: MediaFormat) -> Result<String, CmsError> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|err| CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}"))))?;
    let hex = stack_buf_primitives::FixedAscii::<32>::from_lower_hex(&bytes);
    let mut out = String::with_capacity(32 + 1 + format.extension().len());
    out.push_str(hex.as_str());
    out.push('.');
    out.push_str(format.extension());
    Ok(out)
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
    /// the parent directory. An RAII [`FileCleanupGuard`] cleans up the temporary file on any
    /// error or async cancellation before rename completes.
    pub async fn save(&self, prepared: &PreparedMedia) -> Result<PathBuf, CmsError> {
        use tokio::io::AsyncWriteExt;

        let path = self.resolve_safe_path(prepared.storage_key())?;
        let tmp_path = self.unique_temp_path(prepared.storage_key())?;

        let (mut file, mut tmp_guard) = tokio::spawn(async move {
            let guard = FileCleanupGuard::new(tmp_path);
            let open_path = guard
                .path()
                .ok_or_else(|| std::io::Error::other("temp file guard missing path before open"))?;
            let file = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(open_path)
                .await?;
            Ok::<_, std::io::Error>((file, guard))
        })
        .await
        .map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("temp file open task failed: {err}")))
        })??;

        file.write_all(prepared.cleaned_bytes()).await?;
        file.flush().await?;
        file.sync_all().await?;
        drop(file);

        let tmp_path = tmp_guard.path().ok_or(CmsError::Internal(Cow::Borrowed(
            "temp file guard disarmed before rename",
        )))?;
        tokio::fs::rename(tmp_path, &path).await?;
        tmp_guard.disarm();

        sync_parent_dir(&self.root_dir).await?;
        Ok(path)
    }

    fn unique_temp_path(&self, storage_key: &str) -> Result<PathBuf, CmsError> {
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|err| {
            CmsError::Internal(Cow::Owned(format!("OS CSPRNG unavailable: {err}")))
        })?;
        let hex = stack_buf_primitives::FixedAscii::<16>::from_lower_hex(&nonce);
        let mut name = String::with_capacity(1 + storage_key.len() + 1 + 16 + 4);
        name.push('.');
        name.push_str(storage_key);
        name.push('.');
        name.push_str(hex.as_str());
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
            return Err(CmsError::BadRequest(Cow::Borrowed(
                "storage key escaped media root",
            )));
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
