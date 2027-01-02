//! اختبارات تكامل عبر حدود الحزمة (Crate Boundary) للتمرينين 5 و 6:
//! - التحقق من أن `#[non_exhaustive]` على `HealthProbe` يُلزم بذراع `_ => ...` خارج الحزمة المُعرِّفة.
//! - التحقق من سلوك `probe_severity` و `ReleaseVer::evaluate_upgrade` عبر الواجهة العامة.

#![cfg(test)]
#![forbid(unsafe_code)]

use ex_03_errors_and_macros::{HealthProbe, ReleaseVer, UpgradeImpact, probe_severity};

/// دالة خارجية تطابق `HealthProbe` عبر حدود الحزمة؛ حذف ذراع `_ => ...` سيفشل الترجمة بسبب `#[non_exhaustive]`.
fn external_is_serving(probe: HealthProbe) -> bool {
    match probe {
        HealthProbe::Healthy | HealthProbe::Degraded => true,
        HealthProbe::Overloaded => false,
        _ => false,
    }
}

#[test]
fn non_exhaustive_enum_requires_wildcard_across_crate_boundary() {
    let lib_ast = ex_guard_kit::ParsedSource::parse(include_str!("../src/lib.rs"))
        .expect("src/lib.rs must parse cleanly");
    lib_ast
        .assert_non_exhaustive("src/lib.rs", &["HealthProbe", "RetryBudgetError"])
        .expect("حارس #[non_exhaustive] عبر حدود الحزمة");
    let milestone_ast = ex_guard_kit::ParsedSource::parse(include_str!("../src/milestone.rs"))
        .expect("src/milestone.rs must parse cleanly");
    milestone_ast
        .assert_non_exhaustive("src/milestone.rs", &["PolicyError"])
        .expect("حارس #[non_exhaustive] على PolicyError");
    assert!(
        milestone_ast.struct_all_fields_private("PolicyRule", &["action", "service", "port"]),
        "حارس التغليف في src/milestone.rs: يجب أن تبقى حقول PolicyRule (`action`, `service`, `port`) خاصة"
    );
    let panic_ast = ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!(
        "../src/panic_containment.rs"
    ));
    panic_ast
        .assert_non_exhaustive("src/panic_containment.rs", &["ContainmentError"])
        .expect("حارس #[non_exhaustive] على ContainmentError");
    assert!(
        panic_ast.struct_all_fields_private("IsolatedLedger", &["balance", "poisoned"]),
        "حارس التغليف في src/panic_containment.rs: يجب أن تبقى حقول IsolatedLedger (`balance`, `poisoned`) خاصة"
    );

    assert!(external_is_serving(HealthProbe::Healthy));
    assert!(external_is_serving(HealthProbe::Degraded));
    assert!(!external_is_serving(HealthProbe::Overloaded));
    assert!(!external_is_serving(HealthProbe::Draining));

    assert_eq!(probe_severity(HealthProbe::Healthy), 0);
    assert_eq!(probe_severity(HealthProbe::Degraded), 1);
    assert_eq!(probe_severity(HealthProbe::Overloaded), 2);
    assert_eq!(probe_severity(HealthProbe::Draining), 3);
}

#[test]
fn semver_public_api_works_across_crate_boundary() {
    assert_eq!(
        ReleaseVer::new(1, 0, 0).evaluate_upgrade(ReleaseVer::new(1, 4, 2)),
        UpgradeImpact::Compatible
    );
    assert_eq!(
        ReleaseVer::new(0, 3, 1).evaluate_upgrade(ReleaseVer::new(0, 4, 0)),
        UpgradeImpact::Breaking
    );
    assert_eq!(
        ReleaseVer::new(0, 0, 2).evaluate_upgrade(ReleaseVer::new(0, 0, 1)),
        UpgradeImpact::Downgrade
    );
}

#[cfg(feature = "audit-tags")]
#[test]
fn additive_feature_is_callable_across_crate_boundary() {
    let tenant = ex_03_errors_and_macros::tenant_registry::register_tenant("  AP ", " Data Lab ")
        .expect("يجب أن يُسجّل register_tenant معرّف مستأجر صالحًا");
    assert_eq!(
        ex_03_errors_and_macros::format_audit_tag(&tenant),
        "tag:ap/data-lab"
    );
}
