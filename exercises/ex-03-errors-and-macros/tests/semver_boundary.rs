//! اختبارات تكامل عبر حدود الحزمة (Crate Boundary) للتمرينين 5 و 6:
//! - التحقق من أن `#[non_exhaustive]` على `ApiStatus` يُلزم بذراع `_ => ...` خارج الحزمة المُعرِّفة.
//! - التحقق من سلوك `classify_api_status` و `SemVer::is_cargo_compatible` عبر الواجهة العامة.

#![forbid(unsafe_code)]

use ex_03_errors_and_macros::{ApiStatus, SemVer, classify_api_status};

/// دالة خارجية تطابق `ApiStatus` عبر حدود الحزمة؛ حذف ذراع `_ => ...` سيفشل الترجمة بسبب `#[non_exhaustive]`.
fn external_is_retryable(status: ApiStatus) -> bool {
    match status {
        ApiStatus::RateLimited => true,
        ApiStatus::Ok => false,
        _ => false,
    }
}

#[test]
fn non_exhaustive_enum_requires_wildcard_across_crate_boundary() {
    assert!(!external_is_retryable(ApiStatus::Ok));
    assert!(external_is_retryable(ApiStatus::RateLimited));
    assert!(!external_is_retryable(ApiStatus::Maintenance));

    assert_eq!(classify_api_status(ApiStatus::Ok), "ok");
    assert_eq!(classify_api_status(ApiStatus::RateLimited), "retry");
    assert_eq!(classify_api_status(ApiStatus::Maintenance), "other");
}

#[test]
fn semver_public_api_works_across_crate_boundary() {
    assert!(SemVer::new(1, 0, 0).is_cargo_compatible(SemVer::new(1, 4, 2)));
    assert!(!SemVer::new(0, 3, 1).is_cargo_compatible(SemVer::new(0, 4, 0)));
    assert!(!SemVer::new(0, 0, 1).is_cargo_compatible(SemVer::new(0, 0, 2)));
}

#[cfg(feature = "audit-tags")]
#[test]
fn additive_feature_is_callable_across_crate_boundary() {
    let token = ex_03_errors_and_macros::workspace_auth::issue_token("  Auditor ")
        .expect("يجب أن يُصدر issue_token رمزًا صالحًا");
    assert_eq!(
        ex_03_errors_and_macros::format_audit_tag(&token),
        "audit[tok:auditor]"
    );
}
