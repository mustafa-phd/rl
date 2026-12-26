use super::*;

#[test]
fn checked_ffi_slice_handles_valid_bounds_and_rejects_overflow() {
    let packet = [0x10u8, 0x20, 0x30, 0x40];
    assert_eq!(checked_ffi_slice(&packet, 1, 2), Some(&[0x20u8, 0x30][..]));
    assert_eq!(checked_ffi_slice(&packet, 4, 0), Some(&[][..]));
    assert_eq!(checked_ffi_slice(&packet, 5, 0), None);
    assert_eq!(checked_ffi_slice(&packet, 3, 2), None);
    assert_eq!(checked_ffi_slice(&packet, usize::MAX, 1), None);
    assert_eq!(checked_ffi_slice(&packet, 1, usize::MAX), None);
    assert_eq!(checked_ffi_slice(&[], 0, 0), Some(&[][..]));
    assert_eq!(checked_ffi_slice(&[], 0, 1), None);
}

#[test]
fn audit_span_records_structured_json_and_redacts_secret() {
    let span = AuditSpan::new("ffi_decode", 9042);
    let secret = "top-secret-api-token-9988";
    let log = span.record_redacted(true, "slice_verified", secret);

    assert_eq!(
        log,
        format!(
            "{{\"op\":\"ffi_decode\",\"req_id\":9042,\"ok\":true,\"detail\":\"slice_verified\",\"secret\":\"[REDACTED]\",\"secret_len\":{}}}",
            secret.len()
        )
    );
    assert!(
        !log.contains(secret),
        "ممنوع تسريب قيمة السر الخام في السجلات المهيكلة"
    );

    let err_log = span.record_redacted(false, "auth_failed", "");
    assert_eq!(
        err_log,
        "{\"op\":\"ffi_decode\",\"req_id\":9042,\"ok\":false,\"detail\":\"auth_failed\",\"secret\":\"[REDACTED]\",\"secret_len\":0}"
    );

    // التحقق من صحة تهريب JSON ضد علامات الاقتباس والشرطة المائلة ومحارف التحكم (Log Injection)
    let tricky_span = AuditSpan::new("ffi\"op\\path\x07", 7);
    let tricky_detail = "bad \"quote\" \\ line1\nline2\r\t\x00end";
    let escaped_log = tricky_span.record_redacted(false, tricky_detail, "s3cr3t");
    assert!(
        !escaped_log.contains("s3cr3t"),
        "ممنوع تسريب السر عند وجود محارف خاصة في op/detail"
    );
    assert!(
        !escaped_log.bytes().any(|b| b < 0x20),
        "يجب تهريب جميع محارف التحكم (< 0x20) داخل مخرج JSON"
    );
    assert_eq!(
        escaped_log,
        "{\"op\":\"ffi\\\"op\\\\path\\u0007\",\"req_id\":7,\"ok\":false,\"detail\":\"bad \\\"quote\\\" \\\\ line1\\nline2\\r\\t\\u0000end\",\"secret\":\"[REDACTED]\",\"secret_len\":6}"
    );
}
