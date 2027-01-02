use super::*;

#[test]
fn sigv4_unified_canonicalizer_caps_and_pre_hmac_signed_headers_validation() {
    use CloudPrimitivesError as E;
    let names: Vec<String> = (0..=MAX_SIGNED_HEADERS)
        .map(|i| {
            if i == 0 {
                "host".into()
            } else {
                format!("x-hdr-{i:02}")
            }
        })
        .collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    let signer = SigV4Signer::new([0x5Au8; 32]);
    let (d, r, m, b, k, p) = (
        "20261227",
        "eu-central-1",
        "GET",
        "b",
        "k",
        "UNSIGNED-PAYLOAD",
    );
    let req64 = sign_presigned_s3_request(
        &signer,
        PresignedS3SignInput {
            scope: SigV4Scope {
                date_scope: d,
                region: r,
            },
            target: PresignedS3Target {
                method: m,
                bucket: b,
                key: k,
                content_sha256: p,
            },
            signed_headers: &refs[..MAX_SIGNED_HEADERS],
            validity: SigV4ValidityWindow {
                issued_at: 100,
                expires_at: 200,
            },
        },
    )
    .unwrap();
    let mut buf = [0u8; MAX_SIGNED_HEADERS_BYTES + 64];
    {
        let c = canonicalize_signed_headers_into(&refs[..MAX_SIGNED_HEADERS], &mut buf).unwrap();
        assert_eq!(
            (c.split(';').count(), req64.signed_headers()),
            (MAX_SIGNED_HEADERS, c)
        );
    }
    assert_eq!(
        canonicalize_signed_headers_into(&refs, &mut buf),
        Err(E::InvalidSigV4Input)
    );
    let (exact, over) = (
        "a".repeat(MAX_SIGNED_HEADERS_BYTES),
        "a".repeat(MAX_SIGNED_HEADERS_BYTES + 1),
    );
    assert_eq!(
        canonicalize_signed_headers_into(&[exact.as_str()], &mut buf),
        Ok(exact.as_str())
    );
    assert_eq!(
        canonicalize_signed_headers_into(&[over.as_str()], &mut buf),
        Err(E::InvalidSigV4Input)
    );
    for bad in ["", over.as_str()] {
        let w = PresignedS3Request::from_wire_parts(PresignedS3WireParts {
            target: PresignedS3Target {
                method: m,
                bucket: b,
                key: k,
                content_sha256: p,
            },
            signed_headers: bad,
            validity: SigV4ValidityWindow {
                issued_at: 100,
                expires_at: 200,
            },
            signature: [0u8; 32],
        });
        assert_eq!(
            verify_presigned_s3_request(
                &signer,
                &w,
                PresignedS3VerifyInput {
                    scope: SigV4Scope {
                        date_scope: d,
                        region: r,
                    },
                    target: PresignedS3Target {
                        method: m,
                        bucket: b,
                        key: k,
                        content_sha256: p,
                    },
                    now: 150,
                }
            ),
            Err(E::InvalidSigV4Input)
        );
    }
    let mut s3 = S3BucketStore::new("edge", true).with_starting_upload_id(u64::MAX);
    assert_eq!(
        (s3.begin_multipart("k").unwrap_err(), s3.multipart_count()),
        (E::ClockOverflow, 0)
    );
}
