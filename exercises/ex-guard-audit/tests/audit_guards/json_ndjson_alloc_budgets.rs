//! اختبارات ميزانية التخصيص لـ `json_mini::parse_json` وإعادة استخدام مخزن `render_batch_json`.

use std::borrow::Cow;
use std::rc::Rc;

use ex_guard_audit::batch_render::{BatchItemOutput, JsonFinding, render_batch_json};
use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{ParsedSource, audit_contains_key_before_insert};
use rl_alloc_counter::AllocDelta;

use super::{ALLOC, audit_ctx};

pub(super) fn check_zero_alloc_hot_paths() {
    use ex_ast_core::shared::{
        ident_eq_raw, ident_in_raw, ident_in_string_set, ident_in_stripped_string_set,
        push_stripped_ident, with_stripped_ident,
    };
    let span = proc_macro2::Span::call_site();
    let (normal_id, raw_id) = (
        syn::Ident::new("contains_key", span),
        syn::Ident::new_raw("match", span),
    );
    let make_set = |items: &[&str]| -> std::collections::HashSet<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    };
    let raw_set = make_set(&["contains_key", "r#match"]);
    let stripped_set = make_set(&["contains_key", "match"]);
    let mut scratch = String::with_capacity(64);
    assert!(
        ALLOC.assert_zero_allocs("ex_ast_core_stack_ident_helpers", || {
            scratch.clear();
            push_stripped_ident(&normal_id, &mut scratch);
            scratch.push(':');
            push_stripped_ident(&raw_id, &mut scratch);
            with_stripped_ident(&normal_id, |s| s == "contains_key")
                && with_stripped_ident(&raw_id, |s| s == "match")
                && ident_eq_raw(&normal_id, "contains_key")
                && ident_eq_raw(&raw_id, "match")
                && ident_in_raw(&normal_id, &["insert", "contains_key"])
                && ident_in_raw(&raw_id, &["if", "match"])
                && ident_in_string_set(&normal_id, &raw_set)
                && ident_in_string_set(&raw_id, &raw_set)
                && ident_in_stripped_string_set(&normal_id, &stripped_set)
                && ident_in_stripped_string_set(&raw_id, &stripped_set)
                && scratch == "contains_key:match"
        })
    );

    let clean = ParsedSource::parse(
        "pub fn clean_branches(b: bool, m: u8) { if b { if m == 1 {} else {} } else {} match m { 0 => {} 1 => {} 2 => {} _ => {} } }",
    )
    .expect("parse clean branches");
    let _ = audit_contains_key_before_insert(&audit_ctx(&clean));
    let clean_findings = ALLOC.assert_zero_allocs("audit_contains_key_clean_branches_warm", || {
        audit_contains_key_before_insert(&audit_ctx(&clean))
    });
    assert!(clean_findings.is_empty());

    let ufcs = ParsedSource::parse(
        "pub fn ufcs_non_map(x: &mut Custom) { let _ = Custom::contains_key(x, \"k\"); let _ = Custom::insert(x, \"k\", 1); }",
    )
    .expect("parse non-map ufcs");
    let _ = audit_contains_key_before_insert(&audit_ctx(&ufcs));
    let ufcs_findings = ALLOC.assert_max_allocs(
        "audit_contains_key_non_map_ufcs_warm",
        AllocDelta::new(8, 0),
        || audit_contains_key_before_insert(&audit_ctx(&ufcs)),
    );
    assert!(ufcs_findings.is_empty());
}

fn assert_all_json_strings_borrowed(val: &JsonValue<'_>) {
    match val {
        JsonValue::Str(s) => {
            assert!(
                matches!(s, Cow::Borrowed(_)),
                "expected Cow::Borrowed for unescaped JSON string, got Owned({s:?})"
            );
        }
        JsonValue::Array(items) => {
            for item in items {
                assert_all_json_strings_borrowed(item);
            }
        }
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                assert!(
                    matches!(k, Cow::Borrowed(_)),
                    "expected Cow::Borrowed for unescaped JSON key, got Owned({k:?})"
                );
                assert_all_json_strings_borrowed(v);
            }
        }
        _ => {}
    }
}

pub(super) fn check_json_mini_and_ndjson_render_budgets() {
    // 1. Standalone unescaped JSON string parses with strictly 0 heap allocations.
    let single_str = "\"safety_comments_unescaped_key\"";
    let parsed_str = ALLOC
        .assert_zero_allocs("json_mini_parse_unescaped_str", || parse_json(single_str))
        .expect("parse unescaped string");
    assert_eq!(
        parsed_str,
        JsonValue::Str(Cow::Borrowed("safety_comments_unescaped_key"))
    );
    assert_all_json_strings_borrowed(&parsed_str);

    // 2. Full unescaped NDJSON request object borrows every key and string value (zero string allocs;
    //    only Vec allocations for the 5 Array/Object containers).
    let ndjson_req = r#"{"request_id":"req-42","requests":[{"id":"lesson_01.rs","path":"src/lib.rs","checks":["safety_comments","verifier_sealing","ttl_store_hygiene"],"options":{"skip_cfg_test":true}}]}"#;
    let parsed_req = ALLOC
        .assert_max_allocs(
            "json_mini_parse_unescaped_ndjson_request",
            AllocDelta::new(5, 0),
            || parse_json(ndjson_req),
        )
        .expect("parse unescaped ndjson request");
    assert_all_json_strings_borrowed(&parsed_req);

    // 3. Escaped strings still decode accurately via Cow::Owned.
    let escaped = parse_json(r#""line1\nline2\t\"ok\"""#).expect("parse escaped string");
    assert_eq!(escaped.as_str(), Some("line1\nline2\t\"ok\""));

    // 4. Repeated render_batch_json calls reusing caller-owned `out: &mut String` perform
    //    strictly 0 heap allocations and 0 reallocations in steady state.
    let req_id = JsonValue::Str(Cow::Borrowed("req-42"));
    let outputs = [BatchItemOutput {
        id: "lesson_01.rs",
        findings: vec![JsonFinding {
            file: "lesson_01.rs",
            line: 12,
            kind: "missing_safety_comment",
            item_name: Cow::Borrowed("write_slot"),
            forbidden_derives: vec!["Debug".to_owned(), "Clone".to_owned()],
            detail: Rc::from("unsafe block requires // SAFETY: invariant"),
            audit: "safety_comments",
        }],
        exercise_inspect: None,
        lex: None,
        symbol_index: None,
    }];
    let mut out = String::new();
    render_batch_json(&outputs, 1, Some(&req_id), &mut out);
    let baseline = out.clone();
    assert!(
        baseline.starts_with("{\"schema_version\":1,\"parse_calls\":1,\"request_id\":\"req-42\","),
        "unexpected NDJSON wire header: {baseline}"
    );
    assert!(
        !baseline.contains('\n') && !baseline.contains('\r'),
        "NDJSON response must remain strictly single-line"
    );

    ALLOC.assert_zero_allocs("render_batch_json_steady_state_reuse", || {
        for _ in 0..16 {
            render_batch_json(&outputs, 1, Some(&req_id), &mut out);
        }
    });
    assert_eq!(out, baseline);
}
