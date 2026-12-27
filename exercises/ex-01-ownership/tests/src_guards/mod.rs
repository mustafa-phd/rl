//! فحوص بنيوية عبر `ex_guard_kit::ParsedSource` لوحدات `exercises/ex-01-ownership/src/`.

pub fn assert_src_module_structural_guards() {
    let lib_ast =
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("../../src/lib.rs"));
    assert!(
        !lib_ast.has_any_unsafe_code(),
        "انتهاك الأمان في src/lib.rs: يُمنع استخدام `unsafe` في مختبر المستوى 1"
    );
    for fn_name in [
        "longest_slice",
        "safe_utf8_prefix",
        "split_key_value",
        "append_without_cloning",
        "push_ref",
        "take_field",
        "collect_index_chain",
    ] {
        let body = lib_ast
            .unique_fn_body("src/lib.rs", fn_name)
            .unwrap_or_else(|e| panic!("يجب وجود الدالة `{fn_name}` في src/lib.rs: {e}"));
        assert!(
            !body.contains_call("clone") && !body.contains_call("to_owned"),
            "انتهاك القصّ الصفري في `src/lib.rs::{fn_name}`: يُمنع استخدام `.clone()` أو `.to_owned()`"
        );
    }
    let safe_join_body = lib_ast
        .unique_fn_body("src/lib.rs", "safe_join")
        .expect("يجب وجود `safe_join` في src/lib.rs");
    assert!(
        !safe_join_body.contains_call("canonicalize"),
        "انتهاك نقاء المسار في `src/lib.rs::safe_join`: يُمنع استدعاء `canonicalize`"
    );
    let hrtb_body = lib_ast
        .unique_fn_body("src/lib.rs", "measure_transformed_local")
        .expect("يجب وجود `measure_transformed_local` في src/lib.rs");
    assert!(
        hrtb_body.has_hrtb_fn_pointer(),
        "انتهاك HRTB في `src/lib.rs::measure_transformed_local`: يجب الإبقاء على مؤشر الدالة `for<'a> fn(&'a str) -> &'a str`"
    );

    let lesson_drills_ast = ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!(
        "../../src/lesson_drills.rs"
    ));
    assert!(
        !lesson_drills_ast.has_any_unsafe_code(),
        "انتهاك الأمان في src/lesson_drills.rs: يُمنع استخدام `unsafe` في مختبر المستوى 1"
    );
    let take_count_body = lesson_drills_ast
        .unique_fn_body("src/lesson_drills.rs", "take_and_count_bytes")
        .expect("يجب وجود `take_and_count_bytes` في src/lesson_drills.rs");
    assert!(
        !take_count_body.contains_call("clone") && !take_count_body.contains_call("to_owned"),
        "انتهاك الملكية في `src/lesson_drills.rs::take_and_count_bytes`: يُمنع استخدام `.clone()` أو `.to_owned()`"
    );

    let milestone_ast =
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("../../src/milestone.rs"));
    assert!(
        !milestone_ast.has_any_unsafe_code(),
        "انتهاك الأمان في src/milestone.rs: يُمنع استخدام `unsafe` في مختبر المستوى 1"
    );
    let scan_body = milestone_ast
        .unique_fn_body("src/milestone.rs", "scan_log_file")
        .expect("يجب وجود `scan_log_file` في src/milestone.rs");
    assert!(
        !scan_body.contains_call("unwrap"),
        "انتهاك معالجة الأخطاء في `src/milestone.rs::scan_log_file`: يُمنع استخدام `.unwrap()`"
    );

    let redaction_ast =
        ex_guard_kit::ParsedSource::parse_cached_or_panic(include_str!("../../src/redaction.rs"));
    assert!(
        !redaction_ast.has_any_unsafe_code(),
        "انتهاك الأمان في src/redaction.rs: يُمنع استخدام `unsafe` في مختبر المستوى 1"
    );
    for stage_fn in [
        "redact_kv_stage1",
        "redact_json_strings_stage2",
        "redact_json_containers_stage3",
        "redact_auth_schemes_stage4",
    ] {
        let body = redaction_ast
            .unique_fn_body("src/redaction.rs", stage_fn)
            .unwrap_or_else(|e| panic!("يجب وجود الدالة `{stage_fn}` في src/redaction.rs: {e}"));
        assert!(
            body.sig_compact().contains("Cow<"),
            "انتهاك القصّ الصفري في `src/redaction.rs::{stage_fn}`: يجب الإبقاء على نوع الإرجاع `Cow<'a, str>`"
        );
    }
}
