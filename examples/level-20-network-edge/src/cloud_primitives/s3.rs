//! مخزن كائنات `S3` (`S3BucketStore`) محدود السعة مع دعم الإصدارات والرفع المتعدد الأجزاء.

use super::{CloudPrimitivesError, S3ObjectVersion, sha256_hex};
use secret_primitives::constant_time_eq;
use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::sync::Arc;
use ttl_store::{BoundedTtlStore, OverflowPolicy};

const DEFAULT_S3_MAX_OBJECTS: usize = 1_024;
const DEFAULT_S3_MAX_VERSIONS: usize = 16;
const DEFAULT_S3_MAX_MULTIPART: usize = 128;
const DEFAULT_S3_MAX_PARTS: usize = 1_000;
const DEFAULT_S3_MAX_PART_BYTES: usize = 5 * 1024 * 1024;
const DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES: usize = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
struct S3ObjectBucketEntry {
    key: Arc<str>,
    versions: Vec<S3ObjectVersion>,
}

#[derive(Debug, Clone)]
struct MultipartUpload {
    key: String,
    parts: BTreeMap<u16, Vec<u8>>,
    total_bytes: usize,
}

/// مخزن كائنات `S3` محدود السعة عبر `BoundedTtlStore` مع سقوف بايتات لكل جزء وللرفع المتعدد الأجزاء.
#[derive(Debug, Clone)]
pub struct S3BucketStore {
    bucket_name: Arc<str>,
    public_access_blocked: bool,
    next_version: u64,
    next_upload_id: u64,
    max_versions_per_key: usize,
    max_parts_per_upload: usize,
    max_part_bytes: usize,
    max_multipart_total_bytes: usize,
    objects: BoundedTtlStore<String, S3ObjectBucketEntry>,
    multipart: BoundedTtlStore<u64, MultipartUpload>,
}

impl S3BucketStore {
    pub fn new(bucket_name: &str, public_access_blocked: bool) -> Self {
        Self::with_limits(
            bucket_name,
            public_access_blocked,
            DEFAULT_S3_MAX_OBJECTS,
            DEFAULT_S3_MAX_VERSIONS,
            DEFAULT_S3_MAX_MULTIPART,
            DEFAULT_S3_MAX_PARTS,
        )
    }

    pub fn with_limits(
        bucket_name: &str,
        public_access_blocked: bool,
        max_objects: usize,
        max_versions_per_key: usize,
        max_multipart_uploads: usize,
        max_parts_per_upload: usize,
    ) -> Self {
        Self::with_byte_limits(
            bucket_name,
            public_access_blocked,
            max_objects,
            max_versions_per_key,
            max_multipart_uploads,
            max_parts_per_upload,
            DEFAULT_S3_MAX_PART_BYTES,
            DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_byte_limits(
        bucket_name: &str,
        public_access_blocked: bool,
        max_objects: usize,
        max_versions_per_key: usize,
        max_multipart_uploads: usize,
        max_parts_per_upload: usize,
        max_part_bytes: usize,
        max_multipart_total_bytes: usize,
    ) -> Self {
        Self {
            bucket_name: Arc::from(bucket_name),
            public_access_blocked,
            next_version: 1,
            next_upload_id: 1,
            max_versions_per_key: max_versions_per_key.max(1),
            max_parts_per_upload: max_parts_per_upload.max(1),
            max_part_bytes: max_part_bytes.max(1),
            max_multipart_total_bytes: max_multipart_total_bytes.max(1),
            objects: BoundedTtlStore::new(max_objects.max(1), OverflowPolicy::RejectOnFull),
            multipart: BoundedTtlStore::new(
                max_multipart_uploads.max(1),
                OverflowPolicy::RejectOnFull,
            ),
        }
    }

    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    pub fn multipart_count(&self) -> usize {
        self.multipart.len()
    }

    pub fn put_object(
        &mut self,
        key: &str,
        bytes: Vec<u8>,
        expected_sha256: Option<&str>,
        public_read: bool,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        if public_read && self.public_access_blocked {
            return Err(CloudPrimitivesError::PublicAccessBlocked {
                bucket: Arc::clone(&self.bucket_name),
            });
        }
        let digest = sha256_hex(&bytes);
        if let Some(expected) = expected_sha256
            && !constant_time_eq(digest.as_bytes(), expected.as_bytes())
        {
            return Err(CloudPrimitivesError::ContentDigestMismatch);
        }
        let version = S3ObjectVersion {
            version_id: self.next_version,
            sha256_hex: digest,
            bytes,
        };
        self.next_version += 1;

        if let Some(entry) = self.objects.get_mut(key) {
            if entry.versions.len() >= self.max_versions_per_key {
                let _ = entry.versions.remove(0);
            }
            entry.versions.push(version);
        } else {
            let max_entries = self.objects.max_entries();
            let entry = S3ObjectBucketEntry {
                key: Arc::from(key),
                versions: vec![version],
            };
            self.objects
                .insert_permanent(key.to_string(), entry)
                .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded { max_entries })?;
        }
        self.objects
            .get(key)
            .and_then(|e| e.versions.last())
            .ok_or(CloudPrimitivesError::ContentDigestMismatch)
    }

    pub fn begin_multipart(&mut self, key: &str) -> Result<u64, CloudPrimitivesError> {
        let id = self.next_upload_id;
        self.multipart
            .insert_permanent(
                id,
                MultipartUpload {
                    key: key.to_string(),
                    parts: BTreeMap::new(),
                    total_bytes: 0,
                },
            )
            .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded {
                max_entries: self.multipart.max_entries(),
            })?;
        self.next_upload_id += 1;
        Ok(id)
    }

    pub fn upload_part(
        &mut self,
        upload_id: u64,
        part_number: u16,
        bytes: Vec<u8>,
    ) -> Result<(), CloudPrimitivesError> {
        if part_number == 0 {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        }
        if bytes.len() > self.max_part_bytes {
            return Err(CloudPrimitivesError::MultipartPartTooLarge {
                size: bytes.len(),
                max_bytes: self.max_part_bytes,
            });
        }
        let Some(upload) = self.multipart.get_mut(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        let current_len = upload.parts.len();
        let new_part_len = bytes.len();
        match upload.parts.entry(part_number) {
            Entry::Occupied(mut slot) => {
                let old_len = slot.get().len();
                let next_total = upload
                    .total_bytes
                    .saturating_sub(old_len)
                    .saturating_add(new_part_len);
                if next_total > self.max_multipart_total_bytes {
                    return Err(CloudPrimitivesError::MultipartTotalTooLarge {
                        size: next_total,
                        max_bytes: self.max_multipart_total_bytes,
                    });
                }
                upload.total_bytes = next_total;
                slot.insert(bytes);
            }
            Entry::Vacant(slot) => {
                if current_len >= self.max_parts_per_upload {
                    return Err(CloudPrimitivesError::BucketCapacityExceeded {
                        max_entries: self.max_parts_per_upload,
                    });
                }
                let next_total = upload.total_bytes.saturating_add(new_part_len);
                if next_total > self.max_multipart_total_bytes {
                    return Err(CloudPrimitivesError::MultipartTotalTooLarge {
                        size: next_total,
                        max_bytes: self.max_multipart_total_bytes,
                    });
                }
                upload.total_bytes = next_total;
                slot.insert(bytes);
            }
        }
        Ok(())
    }

    pub fn complete_multipart(
        &mut self,
        upload_id: u64,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        let Some(upload) = self.multipart.remove(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        if upload.parts.is_empty() {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        }
        let mut combined = Vec::with_capacity(upload.total_bytes);
        for (_, chunk) in upload.parts {
            combined.extend_from_slice(&chunk);
        }
        self.put_object(&upload.key, combined, None, false)
    }

    pub fn list_prefix(&self, prefix: &str) -> Vec<&str> {
        let mut out: Vec<&str> = self
            .objects
            .values()
            .filter(|e| e.key.starts_with(prefix))
            .map(|e| e.key.as_ref())
            .collect();
        out.sort_unstable();
        out
    }

    pub fn latest_version(&self, key: &str) -> Option<&S3ObjectVersion> {
        self.objects.get(key).and_then(|e| e.versions.last())
    }
}
