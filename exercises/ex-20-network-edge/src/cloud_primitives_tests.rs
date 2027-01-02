use super::*;

#[test]
fn queue_disposition_handles_visibility_timeout_and_dlq_cap() {
    let ast = ex_guard_kit::ParsedSource::parse(include_str!("cloud_primitives.rs"))
        .expect("cloud_primitives.rs must parse cleanly");
    ast.assert_non_exhaustive("src/cloud_primitives.rs", &["CloudDrillError"])
        .expect("حارس #[non_exhaustive] على CloudDrillError");

    assert_eq!(
        decide_queue_disposition(1, 3, 50, 20),
        QueueDisposition::StillHidden
    );
    // Visibility timeout takes precedence even when attempts >= max_attempts
    assert_eq!(
        decide_queue_disposition(5, 3, 50, 20),
        QueueDisposition::StillHidden
    );
    assert_eq!(
        decide_queue_disposition(1, 3, 50, 50),
        QueueDisposition::LeaseNow
    );
    assert_eq!(
        decide_queue_disposition(3, 3, 50, 50),
        QueueDisposition::MoveToDlq
    );
    assert_eq!(
        decide_queue_disposition(4, 3, 50, 60),
        QueueDisposition::MoveToDlq
    );
}

#[test]
fn saga_compensation_plan_reverses_completed_steps() {
    let plan = build_saga_compensation_plan(&["release_stock", "refund_card", "cancel_label"]);
    assert_eq!(plan, vec!["cancel_label", "refund_card", "release_stock"]);
    assert_eq!(
        build_saga_compensation_plan(&["unlock_inventory"]),
        vec!["unlock_inventory"]
    );
    assert_eq!(
        build_saga_compensation_plan(&["step_a", "step_b", "step_a"]),
        vec!["step_a", "step_b", "step_a"]
    );
    assert_eq!(
        build_saga_compensation_plan(&["debit_wallet", "reserve_seat", "issue_ticket", "notify"]),
        vec!["notify", "issue_ticket", "reserve_seat", "debit_wallet"]
    );
    assert!(build_saga_compensation_plan(&[]).is_empty());
}

#[test]
fn s3_presigned_scope_enforces_sigv4_mac_ttl_cap_and_sealed_witness() {
    let signer = S3PresignSigner::new([0xA5u8; 32]);
    let other_signer = S3PresignSigner::new([0x5Au8; 32]);
    let sha = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    let valid = signer.sign("GET", "docs", "a/b.pdf", sha, 100, 1_000);
    let witness = check_s3_presigned_scope(
        &signer,
        &valid,
        S3PresignedScopeTarget {
            method: "GET",
            bucket: "docs",
            key: "a/b.pdf",
            content_sha256: sha,
        },
        999,
    )
    .expect("valid SigV4 presigned request must yield VerifiedS3Scope witness");
    assert_eq!(witness.authorized_method(), "GET");
    assert_eq!(witness.authorized_bucket(), "docs");
    assert_eq!(witness.authorized_key(), "a/b.pdf");
    assert_eq!(witness.content_sha256(), sha);
    let consumed = witness.execute_once(|m, b, k, h| format!("{m}:{b}/{k}#{h}"));
    assert_eq!(consumed, format!("GET:docs/a/b.pdf#{sha}"));

    // Forged signature (wrong key or flipped bit) must fail with InvalidSignature
    assert_eq!(
        check_s3_presigned_scope(
            &other_signer,
            &valid,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            500
        ),
        Err(CloudDrillError::InvalidSignature)
    );
    let mut forged = signer.sign("GET", "docs", "a/b.pdf", sha, 100, 1_000);
    let mut bad_sig = *forged.signature.as_bytes();
    bad_sig[0] ^= 0x01;
    forged.signature = CtDigest32::new(bad_sig);
    // Forged signature must fail BEFORE expiry/scope checks (no expiry oracle on forged requests)
    assert_eq!(
        check_s3_presigned_scope(
            &signer,
            &forged,
            S3PresignedScopeTarget {
                method: "PUT",
                bucket: "other-bucket",
                key: "other.pdf",
                content_sha256: "tampered"
            },
            2_000
        ),
        Err(CloudDrillError::InvalidSignature)
    );

    // Tampering with signed payload fields invalidates the MAC
    let mut tampered_key = signer.sign("GET", "docs", "a/b.pdf", sha, 100, 1_000);
    tampered_key.key = "a/other.pdf";
    assert_eq!(
        check_s3_presigned_scope(
            &signer,
            &tampered_key,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/other.pdf",
                content_sha256: sha
            },
            500
        ),
        Err(CloudDrillError::InvalidSignature)
    );

    // Scope mismatches (method, bucket, key, content_sha256)
    assert_eq!(
        check_s3_presigned_scope(
            &signer,
            &valid,
            S3PresignedScopeTarget {
                method: "PUT",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            500
        ),
        Err(CloudDrillError::ScopeMismatch)
    );
    assert_eq!(
        check_s3_presigned_scope(
            &signer,
            &valid,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "other-bucket",
                key: "a/b.pdf",
                content_sha256: sha
            },
            500
        ),
        Err(CloudDrillError::ScopeMismatch)
    );
    assert_eq!(
        check_s3_presigned_scope(
            &signer,
            &valid,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/other.pdf",
                content_sha256: sha
            },
            500
        ),
        Err(CloudDrillError::ScopeMismatch)
    );
    assert_eq!(
        check_s3_presigned_scope(
            &signer,
            &valid,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
            },
            500
        ),
        Err(CloudDrillError::ScopeMismatch)
    );
    assert_s3_presigned_scope_ttl_and_window(&signer, sha);
}

fn assert_s3_presigned_scope_ttl_and_window(signer: &S3PresignSigner, sha: &str) {
    let valid = signer.sign("GET", "docs", "a/b.pdf", sha, 100, 1_000);

    // 7-day MAX_SIGV4_EXPIRES_SECS cap: exact 7 days passes, 7 days + 1s fails, inverted window fails
    let exact_7d = signer.sign(
        "GET",
        "docs",
        "a/b.pdf",
        sha,
        100,
        100 + MAX_SIGV4_EXPIRES_SECS,
    );
    assert!(
        check_s3_presigned_scope(
            signer,
            &exact_7d,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            500
        )
        .is_ok()
    );

    let over_7d = signer.sign(
        "GET",
        "docs",
        "a/b.pdf",
        sha,
        100,
        100 + MAX_SIGV4_EXPIRES_SECS + 1,
    );
    assert_eq!(
        check_s3_presigned_scope(
            signer,
            &over_7d,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            500
        ),
        Err(CloudDrillError::ExpirationTooLong)
    );

    let inverted_ttl = signer.sign("GET", "docs", "a/b.pdf", sha, 1_000, 1_000);
    assert_eq!(
        check_s3_presigned_scope(
            signer,
            &inverted_ttl,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            1_000
        ),
        Err(CloudDrillError::ExpirationTooLong)
    );

    // Temporal validity window: inclusive start boundary now == issued_at succeeds,
    // while before issued_at and at/after expires_at fail with PresignedExpired
    let at_issued = check_s3_presigned_scope(
        signer,
        &valid,
        S3PresignedScopeTarget {
            method: "GET",
            bucket: "docs",
            key: "a/b.pdf",
            content_sha256: sha,
        },
        100,
    )
    .expect("inclusive start boundary now == issued_at must succeed");
    assert_eq!(at_issued.authorized_key(), "a/b.pdf");
    assert_eq!(
        check_s3_presigned_scope(
            signer,
            &valid,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            99
        ),
        Err(CloudDrillError::PresignedExpired)
    );
    assert_eq!(
        check_s3_presigned_scope(
            signer,
            &valid,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            1_000
        ),
        Err(CloudDrillError::PresignedExpired)
    );
    assert_eq!(
        check_s3_presigned_scope(
            signer,
            &valid,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            1_001
        ),
        Err(CloudDrillError::PresignedExpired)
    );
    assert_s3_presigned_scope_control_bytes_and_overflow(signer, sha);
}

fn assert_s3_presigned_scope_control_bytes_and_overflow(signer: &S3PresignSigner, sha: &str) {
    // CR/LF/NUL injection in signed fields or target_* fields must be rejected
    let clean = signer.sign("GET", "docs", "a/b.pdf", sha, 100, 1_000);
    for (method, bucket, key, hash) in [
        ("GET\r\n", "docs", "a/b.pdf", sha),
        ("GET", "docs\n", "a/b.pdf", sha),
        ("GET", "docs", "a/b.pdf\0", sha),
        ("GET", "docs", "a/b.pdf", "abc\rdef"),
    ] {
        let injected = signer.sign(method, bucket, key, hash, 100, 1_000);
        assert_eq!(
            check_s3_presigned_scope(
                signer,
                &injected,
                S3PresignedScopeTarget {
                    method,
                    bucket,
                    key,
                    content_sha256: hash,
                },
                500
            ),
            Err(CloudDrillError::InvalidInput)
        );
        // Clean signed request paired with injected target_* must also fail with InvalidInput
        assert_eq!(
            check_s3_presigned_scope(
                signer,
                &clean,
                S3PresignedScopeTarget {
                    method,
                    bucket,
                    key,
                    content_sha256: hash,
                },
                500
            ),
            Err(CloudDrillError::InvalidInput)
        );
        // Injected signed request paired with clean target_* must also fail with InvalidInput
        assert_eq!(
            check_s3_presigned_scope(
                signer,
                &injected,
                S3PresignedScopeTarget {
                    method: "GET",
                    bucket: "docs",
                    key: "a/b.pdf",
                    content_sha256: sha
                },
                500
            ),
            Err(CloudDrillError::InvalidInput)
        );
    }

    // Near-u64::MAX timestamps must not panic or overflow when checking the 7-day cap
    let near_max = signer.sign("GET", "docs", "a/b.pdf", sha, u64::MAX - 10, u64::MAX);
    assert!(
        check_s3_presigned_scope(
            signer,
            &near_max,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            u64::MAX - 5
        )
        .is_ok()
    );
    let max_zero_ttl = signer.sign("GET", "docs", "a/b.pdf", sha, u64::MAX, u64::MAX);
    assert_eq!(
        check_s3_presigned_scope(
            signer,
            &max_zero_ttl,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            u64::MAX
        ),
        Err(CloudDrillError::ExpirationTooLong)
    );
    let max_span = signer.sign("GET", "docs", "a/b.pdf", sha, 100, u64::MAX);
    assert_eq!(
        check_s3_presigned_scope(
            signer,
            &max_span,
            S3PresignedScopeTarget {
                method: "GET",
                bucket: "docs",
                key: "a/b.pdf",
                content_sha256: sha
            },
            500
        ),
        Err(CloudDrillError::ExpirationTooLong)
    );
}
