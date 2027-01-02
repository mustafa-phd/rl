//! عمليات تخزين الكائنات والرفع متعدد الأجزاء المحمي بحارس `RAII` (`MultipartUploadGuard`)
//! وأرقام أجزاء غير صفرية (`NonZeroU16`) تمنع تسرب فتحات الرفع والتحقق الصفري وقت التشغيل.

use super::{
    CloudPrimitivesError, DEFAULT_S3_MAX_MULTIPART, DEFAULT_S3_MAX_MULTIPART_TOTAL_BYTES,
    DEFAULT_S3_MAX_OBJECT_BYTES, DEFAULT_S3_MAX_OBJECTS, DEFAULT_S3_MAX_PART_BYTES,
    DEFAULT_S3_MAX_PARTS, DEFAULT_S3_MAX_TOTAL_BYTES, DEFAULT_S3_MAX_VERSIONS, InlineBucketName,
    sha256_hex_bytes,
};
use secret_primitives::constant_time_eq;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, VecDeque};
use std::num::NonZeroU16;
use std::sync::Arc;
use ttl_store::{BoundedTtlStore, CheckedMonotonicCounter, OverflowPolicy};

/// نسخة محفوظة من كائن داخل مخزن `S3`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S3ObjectVersion {
    pub version_id: u64,
    pub sha256_hex: String,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
struct S3ObjectBucketEntry {
    key: Arc<str>,
    versions: VecDeque<S3ObjectVersion>,
}

#[derive(Debug, Clone)]
struct MultipartUpload {
    key: String,
    parts: BTreeMap<NonZeroU16, Vec<u8>>,
    total_bytes: usize,
}

/// مخزن كائنات `S3` محدود السعة عبر `BoundedTtlStore` مع سقوف بايتات لكل كائن وإجمالي الدلو والرفع المتعدد الأجزاء.
#[derive(Debug, Clone)]
pub struct S3BucketStore {
    bucket_name: InlineBucketName,
    public_access_blocked: bool,
    next_version: CheckedMonotonicCounter,
    next_upload_id: CheckedMonotonicCounter,
    max_versions_per_key: usize,
    max_parts_per_upload: usize,
    max_part_bytes: usize,
    max_multipart_total_bytes: usize,
    max_object_bytes: usize,
    max_total_bytes: usize,
    stored_total_bytes: usize,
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
        Self::with_object_byte_limits(
            bucket_name,
            public_access_blocked,
            max_objects,
            max_versions_per_key,
            max_multipart_uploads,
            max_parts_per_upload,
            max_part_bytes,
            max_multipart_total_bytes,
            DEFAULT_S3_MAX_OBJECT_BYTES,
            DEFAULT_S3_MAX_TOTAL_BYTES,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_object_byte_limits(
        bucket_name: &str,
        public_access_blocked: bool,
        max_objects: usize,
        max_versions_per_key: usize,
        max_multipart_uploads: usize,
        max_parts_per_upload: usize,
        max_part_bytes: usize,
        max_multipart_total_bytes: usize,
        max_object_bytes: usize,
        max_total_bytes: usize,
    ) -> Self {
        Self {
            bucket_name: InlineBucketName::from_str_truncated(bucket_name),
            public_access_blocked,
            next_version: CheckedMonotonicCounter::new(1),
            next_upload_id: CheckedMonotonicCounter::new(1),
            max_versions_per_key: max_versions_per_key.max(1),
            max_parts_per_upload: max_parts_per_upload.max(1),
            max_part_bytes: max_part_bytes.max(1),
            max_multipart_total_bytes: max_multipart_total_bytes.max(1),
            max_object_bytes: max_object_bytes.max(1),
            max_total_bytes: max_total_bytes.max(1),
            stored_total_bytes: 0,
            objects: BoundedTtlStore::new(max_objects.max(1), OverflowPolicy::RejectOnFull),
            multipart: BoundedTtlStore::new(
                max_multipart_uploads.max(1),
                OverflowPolicy::RejectOnFull,
            ),
        }
    }

    pub fn with_starting_version(mut self, start: u64) -> Self {
        self.next_version = CheckedMonotonicCounter::new(start.max(1));
        self
    }

    pub const fn stored_total_bytes(&self) -> usize {
        self.stored_total_bytes
    }

    pub fn multipart_count(&self) -> usize {
        self.multipart.len()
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
        self.objects.get(key).and_then(|e| e.versions.back())
    }
}

/// حارس `RAII` لرفع `S3` متعدد الأجزاء يُحرّر فتحة الرفع تلقائيًا عند `Drop`
/// ما لم يُستهلك بالملكية عبر [`Self::complete`] أو [`Self::abort`].
#[derive(Debug)]
pub struct MultipartUploadGuard<'a> {
    store: Option<&'a mut S3BucketStore>,
    upload_id: u64,
}

impl<'a> MultipartUploadGuard<'a> {
    /// يعيد المعرّف الفريد لعملية الرفع الجارية.
    pub const fn upload_id(&self) -> u64 {
        self.upload_id
    }

    /// يرفع جزءًا برقم جزء غير صفري (`NonZeroU16`) ضمن سقوف حجم الجزء والحجم الكلي.
    pub fn upload_part(
        &mut self,
        part_number: NonZeroU16,
        bytes: Vec<u8>,
    ) -> Result<(), CloudPrimitivesError> {
        let Some(store) = self.store.as_deref_mut() else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload {
                upload_id: self.upload_id,
            });
        };
        if bytes.len() > store.max_part_bytes {
            return Err(CloudPrimitivesError::MultipartPartTooLarge {
                size: bytes.len(),
                max_bytes: store.max_part_bytes,
            });
        }
        let Some(upload) = store.multipart.get_mut(&self.upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload {
                upload_id: self.upload_id,
            });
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
                if next_total > store.max_multipart_total_bytes {
                    return Err(CloudPrimitivesError::MultipartTotalTooLarge {
                        size: next_total,
                        max_bytes: store.max_multipart_total_bytes,
                    });
                }
                upload.total_bytes = next_total;
                slot.insert(bytes);
            }
            Entry::Vacant(slot) => {
                if current_len >= store.max_parts_per_upload {
                    return Err(CloudPrimitivesError::BucketCapacityExceeded {
                        max_entries: store.max_parts_per_upload,
                    });
                }
                let next_total = upload.total_bytes.saturating_add(new_part_len);
                if next_total > store.max_multipart_total_bytes {
                    return Err(CloudPrimitivesError::MultipartTotalTooLarge {
                        size: next_total,
                        max_bytes: store.max_multipart_total_bytes,
                    });
                }
                upload.total_bytes = next_total;
                slot.insert(bytes);
            }
        }
        Ok(())
    }

    /// يُنهي الرفع متعدد الأجزاء بالملكية ويدمج الأجزاء في نسخة كائن جديدة.
    /// عند الفشل يُسقَط الحارس تلقائيًا ليُحرّر فتحة الرفع في `Drop` دون تسريب.
    pub fn complete(mut self) -> Result<&'a S3ObjectVersion, CloudPrimitivesError> {
        let upload_id = self.upload_id;
        {
            let Some(store) = self.store.as_deref() else {
                return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
            };
            let Some(upload) = store.multipart.get(&upload_id) else {
                return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
            };
            if upload.parts.is_empty() {
                return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
            }
            if upload.total_bytes > store.max_object_bytes {
                return Err(CloudPrimitivesError::ObjectTooLarge {
                    size: upload.total_bytes,
                    max_bytes: store.max_object_bytes,
                });
            }
            let existing = store.objects.get(upload.key.as_str());
            if existing.is_none() && store.objects.len() >= store.objects.max_entries() {
                return Err(CloudPrimitivesError::BucketCapacityExceeded {
                    max_entries: store.objects.max_entries(),
                });
            }
            let evicted_bytes = existing
                .filter(|entry| entry.versions.len() >= store.max_versions_per_key)
                .and_then(|entry| entry.versions.front())
                .map_or(0, |ver| ver.bytes.len());
            let next_total = store
                .stored_total_bytes
                .saturating_sub(evicted_bytes)
                .saturating_add(upload.total_bytes);
            if next_total > store.max_total_bytes {
                return Err(CloudPrimitivesError::BucketByteLimitExceeded {
                    size: next_total,
                    max_bytes: store.max_total_bytes,
                });
            }
            store
                .next_version
                .try_peek_next()
                .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
        }

        let Some(store) = self.store.take() else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        let Some(upload) = store.multipart.remove(&upload_id) else {
            return Err(CloudPrimitivesError::InvalidMultipartUpload { upload_id });
        };
        let mut combined = Vec::with_capacity(upload.total_bytes);
        for chunk in upload.parts.values() {
            combined.extend_from_slice(chunk);
        }
        store.put_object_in(std::borrow::Cow::Owned(upload.key), combined, None, false)
    }

    /// يُلغي الرفع متعدد الأجزاء صراحةً ويحرّر فتحته فورًا.
    pub fn abort(mut self) {
        if let Some(store) = self.store.take() {
            let _ = store.multipart.remove(&self.upload_id);
        }
    }
}

impl Drop for MultipartUploadGuard<'_> {
    fn drop(&mut self) {
        if let Some(store) = self.store.take() {
            let _ = store.multipart.remove(&self.upload_id);
        }
    }
}

impl S3BucketStore {
    pub fn object_count(&self) -> usize {
        self.objects.len()
    }

    pub(super) fn put_object_in(
        &mut self,
        key: std::borrow::Cow<'_, str>,
        bytes: Vec<u8>,
        expected_sha256: Option<&str>,
        public_read: bool,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        if public_read && self.public_access_blocked {
            return Err(CloudPrimitivesError::PublicAccessBlocked {
                bucket: self.bucket_name,
            });
        }
        let payload_len = bytes.len();
        if payload_len > self.max_object_bytes {
            return Err(CloudPrimitivesError::ObjectTooLarge {
                size: payload_len,
                max_bytes: self.max_object_bytes,
            });
        }
        let existing = self.objects.get(key.as_ref());
        let key_exists = existing.is_some();
        let max_entries = self.objects.max_entries();
        if !key_exists && self.objects.len() >= max_entries {
            return Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries });
        }
        let evicted_bytes = existing
            .filter(|entry| entry.versions.len() >= self.max_versions_per_key)
            .and_then(|entry| entry.versions.front())
            .map_or(0, |ver| ver.bytes.len());
        let next_total = self
            .stored_total_bytes
            .saturating_sub(evicted_bytes)
            .saturating_add(payload_len);
        if next_total > self.max_total_bytes {
            return Err(CloudPrimitivesError::BucketByteLimitExceeded {
                size: next_total,
                max_bytes: self.max_total_bytes,
            });
        }
        self.next_version
            .try_peek_next()
            .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
        let digest_bytes = sha256_hex_bytes(&bytes);
        if let Some(expected) = expected_sha256
            && !constant_time_eq(&digest_bytes, expected.as_bytes())
        {
            return Err(CloudPrimitivesError::ContentDigestMismatch);
        }
        let version_id = self
            .next_version
            .try_next()
            .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
        let digest = std::str::from_utf8(&digest_bytes)
            .unwrap_or_default()
            .to_owned();
        let version = S3ObjectVersion {
            version_id,
            sha256_hex: digest,
            bytes,
        };

        if key_exists {
            let entry = self
                .objects
                .get_mut(key.as_ref())
                .ok_or(CloudPrimitivesError::ContentDigestMismatch)?;
            let mut removed_bytes = 0usize;
            if entry.versions.len() >= self.max_versions_per_key
                && let Some(evicted) = entry.versions.pop_front()
            {
                removed_bytes = evicted.bytes.len();
            }
            entry.versions.push_back(version);
            self.stored_total_bytes = self
                .stored_total_bytes
                .saturating_sub(removed_bytes)
                .saturating_add(payload_len);
            return entry
                .versions
                .back()
                .ok_or(CloudPrimitivesError::ContentDigestMismatch);
        }
        let entry = S3ObjectBucketEntry {
            key: Arc::from(key.as_ref()),
            versions: VecDeque::from([version]),
        };
        let lookup_key = Arc::clone(&entry.key);
        self.objects
            .insert_permanent(key.into_owned(), entry)
            .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded { max_entries })?;
        self.stored_total_bytes = self.stored_total_bytes.saturating_add(payload_len);
        self.objects
            .get(lookup_key.as_ref())
            .and_then(|e| e.versions.back())
            .ok_or(CloudPrimitivesError::ContentDigestMismatch)
    }

    pub fn put_object(
        &mut self,
        key: &str,
        bytes: Vec<u8>,
        expected_sha256: Option<&str>,
        public_read: bool,
    ) -> Result<&S3ObjectVersion, CloudPrimitivesError> {
        self.put_object_in(
            std::borrow::Cow::Borrowed(key),
            bytes,
            expected_sha256,
            public_read,
        )
    }

    /// يبدأ رفعًا متعدد الأجزاء ويعيد حارس `RAII` ([`MultipartUploadGuard`])
    /// يضمن تحرير الفتحة تلقائيًا عند الفشل أو الخروج المبكر بـ `?`.
    pub fn begin_multipart(
        &mut self,
        key: &str,
    ) -> Result<MultipartUploadGuard<'_>, CloudPrimitivesError> {
        let max_entries = self.multipart.max_entries();
        if self.multipart.len() >= max_entries {
            return Err(CloudPrimitivesError::BucketCapacityExceeded { max_entries });
        }
        let id = self
            .next_upload_id
            .try_next()
            .map_err(|_| CloudPrimitivesError::ClockOverflow)?;
        self.multipart
            .insert_permanent(
                id,
                MultipartUpload {
                    key: key.to_string(),
                    parts: BTreeMap::new(),
                    total_bytes: 0,
                },
            )
            .map_err(|_| CloudPrimitivesError::BucketCapacityExceeded { max_entries })?;
        Ok(MultipartUploadGuard {
            store: Some(self),
            upload_id: id,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_primitives::EdgeQueue;

    #[test]
    fn edge_queue_and_s3_bucket_checked_counters_fail_closed_at_u64_max() {
        let mut queue = EdgeQueue::new(4, 2, 10);
        assert_eq!(
            queue.enqueue("max-ts", b"payload".to_vec(), u64::MAX),
            Err(CloudPrimitivesError::ClockOverflow)
        );
        assert!(queue.is_empty());
        assert_eq!(queue.next_id.current(), 1);

        queue.next_id = CheckedMonotonicCounter::new(u64::MAX);
        assert_eq!(
            queue.enqueue("overflow-id", b"payload".to_vec(), 100),
            Err(CloudPrimitivesError::ClockOverflow)
        );
        assert!(queue.is_empty());
        assert_eq!(queue.next_id.current(), u64::MAX);

        let mut bucket = S3BucketStore::new("assets", true);
        bucket.next_version = CheckedMonotonicCounter::new(u64::MAX);
        assert_eq!(
            bucket.put_object("k1", b"data".to_vec(), None, false),
            Err(CloudPrimitivesError::ClockOverflow)
        );
        assert_eq!(bucket.object_count(), 0);
        assert_eq!(bucket.stored_total_bytes(), 0);
        assert_eq!(bucket.next_version.current(), u64::MAX);

        bucket.next_upload_id = CheckedMonotonicCounter::new(u64::MAX);
        assert_eq!(
            bucket.begin_multipart("k2").unwrap_err(),
            CloudPrimitivesError::ClockOverflow
        );
        assert_eq!(bucket.multipart_count(), 0);
        assert_eq!(bucket.next_upload_id.current(), u64::MAX);
    }

    #[test]
    fn edge_queue_lease_token_and_ack_seq_fail_closed_at_u64_max_without_mutation() {
        let mut queue = EdgeQueue::new(4, 2, 10);
        assert_eq!(queue.enqueue("m1", b"a".to_vec(), 100), Ok(Some(1)));
        assert_eq!(queue.enqueue("m2", b"b".to_vec(), 100), Ok(Some(2)));

        queue.next_lease_token = CheckedMonotonicCounter::new(u64::MAX - 1);
        let first_lease = queue
            .try_lease_next(100)
            .expect("u64::MAX - 1 lease succeeds")
            .expect("m1 leased");
        assert_eq!(queue.next_lease_token.current(), u64::MAX);

        // At u64::MAX, try_lease_next must fail closed with zero state mutation.
        let len_before = queue.len();
        let dlq_before = queue.dlq().len();
        assert_eq!(
            queue.try_lease_next(101),
            Err(CloudPrimitivesError::ClockOverflow)
        );
        assert_eq!(queue.len(), len_before);
        assert_eq!(queue.dlq().len(), dlq_before);
        assert_eq!(queue.next_lease_token.current(), u64::MAX);

        // ack_seq at u64::MAX - 1 succeeds and advances to u64::MAX.
        queue.ack_seq = CheckedMonotonicCounter::new(u64::MAX - 1);
        assert_eq!(queue.ack(first_lease, 101), Ok(()));
        assert_eq!(queue.ack_seq.current(), u64::MAX);
        assert_eq!(queue.acked_keys_len(), 1);
        assert_eq!(queue.len(), 1);

        // Lease m2 with a fresh token, then verify ack fails closed at u64::MAX with zero mutation.
        queue.next_lease_token = CheckedMonotonicCounter::new(10);
        let second_lease = queue
            .try_lease_next(102)
            .expect("lease m2")
            .expect("m2 leased");
        assert_eq!(
            queue.ack(second_lease, 103),
            Err(CloudPrimitivesError::ClockOverflow)
        );
        assert_eq!(queue.len(), 1);
        assert_eq!(queue.acked_keys_len(), 1);
        assert_eq!(queue.idempotency_index_len(), 1);
        assert_eq!(queue.ack_seq.current(), u64::MAX);
    }
}
