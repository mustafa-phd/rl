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
fn s3_presigned_scope_enforces_expiry_and_exact_method_key() {
    assert_eq!(
        check_s3_presigned_scope(
            "GET", "docs", "a/b.pdf", 1_000, "GET", "docs", "a/b.pdf", 999
        ),
        Ok(())
    );
    assert_eq!(
        check_s3_presigned_scope(
            "GET", "docs", "a/b.pdf", 1_000, "GET", "docs", "a/b.pdf", 1_000
        ),
        Err(CloudDrillError::PresignedExpired)
    );
    assert_eq!(
        check_s3_presigned_scope(
            "GET", "docs", "a/b.pdf", 1_000, "GET", "docs", "a/b.pdf", 1_001
        ),
        Err(CloudDrillError::PresignedExpired)
    );
    assert_eq!(
        check_s3_presigned_scope(
            "GET", "docs", "a/b.pdf", 1_000, "PUT", "docs", "a/b.pdf", 500
        ),
        Err(CloudDrillError::ScopeMismatch)
    );
    assert_eq!(
        check_s3_presigned_scope(
            "GET",
            "docs",
            "a/b.pdf",
            1_000,
            "GET",
            "other-bucket",
            "a/b.pdf",
            500
        ),
        Err(CloudDrillError::ScopeMismatch)
    );
    assert_eq!(
        check_s3_presigned_scope(
            "GET",
            "docs",
            "a/b.pdf",
            1_000,
            "GET",
            "docs",
            "a/other.pdf",
            500
        ),
        Err(CloudDrillError::ScopeMismatch)
    );
    // Expiry must take precedence over scope mismatch when both fail
    assert_eq!(
        check_s3_presigned_scope(
            "GET",
            "docs",
            "a/b.pdf",
            1_000,
            "PUT",
            "other-bucket",
            "other.pdf",
            1_000
        ),
        Err(CloudDrillError::PresignedExpired)
    );
}
