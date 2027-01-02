//! اختبارات واجهة المترجم (`trybuild`) للتحقق من حالات النجاح ورسائل ومواضع أخطاء `syn::Error::new_spanned`.

#![cfg(test)]
#[test]
fn proc_macro_ui_diagnostics() {
    let t = trybuild::TestCases::new();
    t.pass("tests/ui/valid_macros.rs");
    t.compile_fail("tests/ui/union_unsupported.rs");
    t.compile_fail("tests/ui/empty_audit_tag.rs");
    t.compile_fail("tests/ui/const_fn_audit_call.rs");
    t.compile_fail("tests/ui/invalid_method.rs");
    t.compile_fail("tests/ui/missing_leading_slash.rs");
    t.compile_fail("tests/ui/duplicate_route.rs");
}
