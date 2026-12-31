//! فحوص بنيوية عبر `ex_guard_kit::ParsedSource` لوحدات `exercises/ex-01-ownership/src/`.

use std::collections::{BTreeSet, HashSet, VecDeque};

use ex_guard_kit::ast::walker::{AstEvent, any_in_file};
use ex_guard_kit::{FnBody, ParsedSource};

const FORBIDDEN_ALLOC_CALLS: &[&str] = &["clone", "to_owned", "to_string"];
const FORBIDDEN_PANIC_CALLS: &[&str] = &["unwrap", "expect"];

fn collect_same_file_fn_names(parsed: &ParsedSource) -> Vec<String> {
    let mut names = BTreeSet::new();
    any_in_file(parsed.file(), |ev| {
        match ev {
            AstEvent::ItemFn(item_fn) => {
                names.insert(item_fn.sig.ident.to_string());
            }
            AstEvent::ImplItemFn(method) => {
                names.insert(method.sig.ident.to_string());
            }
            _ => {}
        }
        false
    });
    names.into_iter().collect()
}

fn find_reachable_violation(
    parsed: &ParsedSource,
    file_label: &str,
    root_fn: &str,
    check_body: impl Fn(&FnBody<'_>, &ParsedSource) -> Option<&'static str>,
) -> Result<(), String> {
    let root_body = parsed
        .unique_fn_body(file_label, root_fn)
        .map_err(|e| format!("يجب وجود الدالة `{root_fn}` في {file_label}: {e}"))?;

    if let Some(violation) = check_body(&root_body, parsed) {
        return Err(format!(
            "`{file_label}::{root_fn}` يحتوي استدعاءً محظورًا `{violation}`"
        ));
    }

    let same_file_fns = collect_same_file_fn_names(parsed);
    let mut visited = HashSet::new();
    visited.insert(root_fn.to_string());
    let mut queue = VecDeque::new();

    for candidate in &same_file_fns {
        if !visited.contains(candidate)
            && root_body.contains_reachable_call_in_source(parsed, candidate)
        {
            visited.insert(candidate.clone());
            queue.push_back(candidate.clone());
        }
    }

    while let Some(helper_name) = queue.pop_front() {
        for helper_body in parsed.fn_bodies(&helper_name) {
            if let Some(violation) = check_body(&helper_body, parsed) {
                return Err(format!(
                    "`{file_label}::{root_fn}` يصل عبر الدالة المساعدة `{helper_name}` إلى استدعاء محظور `{violation}`"
                ));
            }
            for candidate in &same_file_fns {
                if !visited.contains(candidate)
                    && helper_body.contains_reachable_call_in_source(parsed, candidate)
                {
                    visited.insert(candidate.clone());
                    queue.push_back(candidate.clone());
                }
            }
        }
    }

    Ok(())
}

fn check_forbidden_allocation(body: &FnBody<'_>, parsed: &ParsedSource) -> Option<&'static str> {
    for &callee in FORBIDDEN_ALLOC_CALLS {
        if body.contains_reachable_call_in_source(parsed, callee) {
            return Some(callee);
        }
    }
    if body.contains_reachable_associated_call("String", "from") {
        return Some("String::from");
    }
    if body.contains_reachable_macro_call("format") {
        return Some("format!");
    }
    None
}

fn check_forbidden_panic_unwrap(body: &FnBody<'_>, parsed: &ParsedSource) -> Option<&'static str> {
    FORBIDDEN_PANIC_CALLS
        .iter()
        .copied()
        .find(|&callee| body.contains_reachable_call_in_source(parsed, callee))
}

fn verify_zero_copy_fn(
    parsed: &ParsedSource,
    file_label: &str,
    fn_name: &str,
) -> Result<(), String> {
    find_reachable_violation(parsed, file_label, fn_name, check_forbidden_allocation)
}

fn verify_no_unwrap_or_expect_fn(
    parsed: &ParsedSource,
    file_label: &str,
    fn_name: &str,
) -> Result<(), String> {
    find_reachable_violation(parsed, file_label, fn_name, check_forbidden_panic_unwrap)
}

fn assert_src_guards_self_checks() {
    let alloc_bypasses = [
        (
            "direct .clone()",
            "pub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str { let _ = a.clone(); a }",
        ),
        (
            "direct .to_owned()",
            "pub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str { let _ = a.to_owned(); a }",
        ),
        (
            "direct .to_string()",
            "pub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str { let _ = a.to_string(); a }",
        ),
        (
            "direct String::from",
            "pub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str { let _ = String::from(a); a }",
        ),
        (
            "direct format!",
            "pub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str { let _ = format!(\"{a}\"); a }",
        ),
        (
            "single-hop helper .clone()",
            "fn sneak(s: &str) -> String { s.clone().to_string() }\npub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str { let _ = sneak(a); a }",
        ),
        (
            "multi-hop helper String::from",
            "fn hop2(s: &str) -> String { String::from(s) }\nfn hop1(s: &str) -> String { hop2(s) }\npub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str { let _ = hop1(a); a }",
        ),
        (
            "helper format! in lesson_drills",
            "fn fmt_helper(s: &str) -> String { format!(\"{s}\") }\npub fn take_and_count_bytes(payload: String) -> (String, usize) { let _ = fmt_helper(&payload); let n = payload.len(); (payload, n) }",
        ),
    ];

    for (label, snippet) in alloc_bypasses {
        let parsed = ParsedSource::parse(snippet)
            .unwrap_or_else(|e| panic!("self-check snippet `{label}` failed to parse: {e}"));
        let target = if snippet.contains("take_and_count_bytes") {
            "take_and_count_bytes"
        } else {
            "longest_slice"
        };
        assert!(
            verify_zero_copy_fn(&parsed, "self_check.rs", target).is_err(),
            "self-check: zero-copy guard must reject `{label}`"
        );
    }

    let valid_zero_copy_src = r#"
// Comments mentioning .clone(), .to_owned(), .to_string(), String::from, format! must be ignored
pub fn longest_slice<'a>(a: &'a str, _b: &'a str) -> &'a str {
    let _ = __ast_fragment_only;
    let _msg = "a.clone() String::from(a) format!(\"{a}\")";
    a
}

pub fn unrelated_allocating_fn(a: &str) -> String {
    format!("{}:{}", String::from(a), a.to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn unit_test_may_allocate() {
        let owned = String::from("abc").clone();
        let _ = format!("{owned}");
    }
}
"#;
    let valid_parsed = ParsedSource::parse(valid_zero_copy_src).expect("valid zero-copy snippet");
    assert!(
        verify_zero_copy_fn(&valid_parsed, "self_check.rs", "longest_slice").is_ok(),
        "self-check: comments, string literals, unrelated functions, and #[cfg(test)] must not trigger false positives"
    );

    let panic_bypasses = [
        (
            "direct .unwrap()",
            "pub fn scan_log_file() -> Result<(), ()> { let _ = Some(1).unwrap(); Ok(()) }",
        ),
        (
            "direct .expect()",
            "pub fn scan_log_file() -> Result<(), ()> { let _ = Some(1).expect(\"boom\"); Ok(()) }",
        ),
        (
            "helper .expect()",
            "fn read_helper() -> usize { Some(1).expect(\"boom\") }\npub fn scan_log_file() -> Result<(), ()> { let _ = read_helper(); Ok(()) }",
        ),
    ];

    for (label, snippet) in panic_bypasses {
        let parsed = ParsedSource::parse(snippet)
            .unwrap_or_else(|e| panic!("self-check snippet `{label}` failed to parse: {e}"));
        assert!(
            verify_no_unwrap_or_expect_fn(&parsed, "self_check.rs", "scan_log_file").is_err(),
            "self-check: scan_log_file guard must reject `{label}`"
        );
    }

    let valid_milestone_src = r#"
// .unwrap() and .expect() in comments must be ignored
pub fn scan_log_file() -> Result<usize, &'static str> {
    let _ = __ast_fragment_only;
    let _msg = ".unwrap() .expect(\"ignored\")";
    let v = __ast_fragment_result?;
    Ok(v)
}

#[cfg(test)]
mod tests {
    #[test]
    fn test_may_unwrap_and_expect() {
        let _ = Some(1).unwrap();
        let _ = Some(2).expect("ok");
    }
}
"#;
    let valid_milestone =
        ParsedSource::parse(valid_milestone_src).expect("valid milestone snippet");
    assert!(
        verify_no_unwrap_or_expect_fn(&valid_milestone, "self_check.rs", "scan_log_file").is_ok(),
        "self-check: valid scan_log_file with ? and #[cfg(test)] unwrap/expect must be accepted"
    );
}

pub fn assert_src_module_structural_guards() {
    assert_src_guards_self_checks();

    let lib_ast = ParsedSource::parse_cached_or_panic(include_str!("../../src/lib.rs"));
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
        "parse_kv_records",
        "split_borrow_add",
        "reborrow_and_append",
        "collect_index_chain",
    ] {
        if let Err(err) = verify_zero_copy_fn(&lib_ast, "src/lib.rs", fn_name) {
            panic!(
                "انتهاك القصّ الصفري في `src/lib.rs::{fn_name}`: يُمنع استخدام `.clone()` أو `.to_owned()` أو `.to_string()` أو `String::from` أو `format!` (مباشرةً أو عبر دوال مساعدة): {err}"
            );
        }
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

    let lesson_drills_ast =
        ParsedSource::parse_cached_or_panic(include_str!("../../src/lesson_drills.rs"));
    assert!(
        !lesson_drills_ast.has_any_unsafe_code(),
        "انتهاك الأمان في src/lesson_drills.rs: يُمنع استخدام `unsafe` في مختبر المستوى 1"
    );
    if let Err(err) = verify_zero_copy_fn(
        &lesson_drills_ast,
        "src/lesson_drills.rs",
        "take_and_count_bytes",
    ) {
        panic!(
            "انتهاك الملكية في `src/lesson_drills.rs::take_and_count_bytes`: يُمنع استخدام `.clone()` أو `.to_owned()` أو `.to_string()` أو `String::from` أو `format!` (مباشرةً أو عبر دوال مساعدة): {err}"
        );
    }

    let milestone_ast = ParsedSource::parse_cached_or_panic(include_str!("../../src/milestone.rs"));
    assert!(
        !milestone_ast.has_any_unsafe_code(),
        "انتهاك الأمان في src/milestone.rs: يُمنع استخدام `unsafe` في مختبر المستوى 1"
    );
    if let Err(err) =
        verify_no_unwrap_or_expect_fn(&milestone_ast, "src/milestone.rs", "scan_log_file")
    {
        panic!(
            "انتهاك معالجة الأخطاء في `src/milestone.rs::scan_log_file`: يُمنع استخدام `.unwrap()` أو `.expect()` (مباشرةً أو عبر دوال مساعدة): {err}"
        );
    }

    let redaction_ast = ParsedSource::parse_cached_or_panic(include_str!("../../src/redaction.rs"));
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
            body.sig_compact().contains("&mutString") && body.sig_compact().contains("->bool"),
            "انتهاك صياغة المستوى 1 في `src/redaction.rs::{stage_fn}`: يجب الإبقاء على التوقيع الموضعي `(line: &str, out: &mut String) -> bool`"
        );
    }
}
