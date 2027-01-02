//! اختبارات واجهة المترجم (`trybuild`) للتحقق من نجاح الماكروز الإجرائية على المدخلات الصالحة
//! ورسائل `compile_error!` على المدخلات غير المدعومة (`enum`, `union`, tuple/unit struct, empty tag, non-function).

#![cfg(test)]
#![forbid(unsafe_code)]

use ex_03_errors_and_macros::{AuditFields, trace_tag};

#[derive(AuditFields)]
#[allow(dead_code)]
struct UiProbeRecord {
    r#type: u8,
    region: &'static str,
}

#[trace_tag("level3.ui.probe")]
fn ui_probe_handler(v: u32) -> u32 {
    v
}

#[test]
fn proc_macro_ui_diagnostics() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui/valid_macros.rs");
    t.compile_fail("tests/ui/enum_unsupported.rs");
    t.compile_fail("tests/ui/union_unsupported.rs");
    t.compile_fail("tests/ui/tuple_struct_unsupported.rs");
    t.compile_fail("tests/ui/unit_struct_unsupported.rs");
    t.compile_fail("tests/ui/empty_trace_tag.rs");
    t.compile_fail("tests/ui/non_function_trace_tag.rs");
    drop(t);

    // بعد نجاح اختبارات trybuild، نتحقق من اكتمال التنفيذ الفعلي للماكروز الإجرائية
    // بحيث يفشل هذا الاختبار على مستودع البداية غير المحلول وينجح عند إكمال الحل.
    assert_eq!(UiProbeRecord::field_names(), &["type", "region"]);
    assert_eq!(UiProbeRecord::field_count(), 2);
    assert_eq!(ui_probe_handler(7), 7);
    assert_eq!(ui_probe_handler_tag(), "level3.ui.probe");
}
