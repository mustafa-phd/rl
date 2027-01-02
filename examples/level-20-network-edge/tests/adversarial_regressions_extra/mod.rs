use super::*;

#[test]
fn s3_bucket_enforces_multipart_and_object_byte_caps() {
    // S3BucketStore per-part and total byte caps with RAII MultipartUploadGuard
    let mut s3 = S3BucketStore::with_limits(
        "b",
        true,
        S3BucketLimits::default()
            .with_max_objects(4)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(2)
            .with_max_parts_per_upload(10)
            .with_max_part_bytes(4)
            .with_max_multipart_total_bytes(6),
    );
    let mut upload = s3.begin_multipart("obj").unwrap();
    let p1 = std::num::NonZeroU16::new(1).unwrap();
    let p2 = std::num::NonZeroU16::new(2).unwrap();
    assert_eq!(
        upload.upload_part(p1, vec![0u8; 5]),
        Err(CloudPrimitivesError::MultipartPartTooLarge {
            size: 5,
            max_bytes: 4,
        })
    );
    upload.upload_part(p1, vec![1u8; 4]).unwrap();
    assert_eq!(
        upload.upload_part(p2, vec![2u8; 3]),
        Err(CloudPrimitivesError::MultipartTotalTooLarge {
            size: 7,
            max_bytes: 6,
        })
    );
    upload.upload_part(p2, vec![2u8; 2]).unwrap();
    let obj = upload.complete().unwrap();
    assert_eq!(obj.bytes.len(), 6);

    // S3BucketStore per-object & total bucket byte caps with version eviction accounting
    let mut capped = S3BucketStore::with_limits(
        "c",
        true,
        S3BucketLimits::default()
            .with_max_objects(4)
            .with_max_versions_per_key(2)
            .with_max_multipart_uploads(2)
            .with_max_parts_per_upload(8)
            .with_max_part_bytes(8)
            .with_max_multipart_total_bytes(16)
            .with_max_object_bytes(8)
            .with_max_total_bytes(12),
    );
    assert_eq!(
        capped.put_object("huge", vec![0u8; 9], None, false),
        Err(CloudPrimitivesError::ObjectTooLarge {
            size: 9,
            max_bytes: 8,
        })
    );
    assert_eq!(capped.stored_total_bytes(), 0);

    capped.put_object("k1", vec![1u8; 6], None, false).unwrap();
    capped.put_object("k1", vec![2u8; 6], None, false).unwrap();
    assert_eq!(capped.stored_total_bytes(), 12);

    // Adding a new key exceeds total cap (12 + 1 > 12)
    assert_eq!(
        capped.put_object("k2", vec![3u8; 1], None, false),
        Err(CloudPrimitivesError::BucketByteLimitExceeded {
            size: 13,
            max_bytes: 12,
        })
    );
    // Overwriting k1 evicts oldest 6-byte version, so a 4-byte v3 succeeds (12 - 6 + 4 = 10)
    capped.put_object("k1", vec![4u8; 4], None, false).unwrap();
    assert_eq!(capped.stored_total_bytes(), 10);
    // Now a 2-byte object on k2 fits exactly (10 + 2 = 12)
    capped.put_object("k2", vec![5u8; 2], None, false).unwrap();
    assert_eq!(capped.stored_total_bytes(), 12);
}
