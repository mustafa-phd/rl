//! اختبارات ميزانية التخصيص لـ `json_mini::parse_json` وإعادة استخدام مخزن `render_batch_json`.

use std::borrow::Cow;
use std::rc::Rc;

use ex_guard_audit::batch_render::{BatchItemOutput, JsonFinding, render_batch_json};
use ex_guard_audit::json_mini::{JsonValue, parse_json};
use ex_guard_audit::{
    FilteredAstView, ParsedSource, audit_contains_key_before_insert, audit_csp_policy,
    audit_ctor_safety, audit_fail_closed_clock, audit_filtered_verifiers, audit_level_hygiene,
    audit_non_clone_secret, audit_plaintext_and_ssrf, audit_security_drift,
    audit_ttl_store_hygiene, audit_unbounded_capacity,
};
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
    check_security_drift_alloc_budget();
}

fn check_security_drift_alloc_budget() {
    let clean_drift = ParsedSource::parse(concat!(
        "pub fn clean_multi_call(a: u64, b: u64) -> Option<u64> {",
        " let x = alpha::beta::gamma(a, b); let y = delta::epsilon::zeta(x);",
        " let z = foo::bar(y); let w = baz::qux::quux(z);",
        " let sum = a.checked_add(b)?; let prod = u64::checked_mul(sum, w)?;",
        " let _ = other::pkg::finalize(prod); Some(prod) }",
    ))
    .expect("parse clean security_drift sample");
    let _ = audit_security_drift(&audit_ctx(&clean_drift));
    let clean_findings = ALLOC.assert_max_allocs(
        "audit_security_drift_clean_multi_call_warm",
        AllocDelta::new(48, 0),
        || audit_security_drift(&audit_ctx(&clean_drift)),
    );
    assert!(clean_findings.is_empty(), "got: {clean_findings:?}");

    let bad_drift = ParsedSource::parse(concat!(
        "pub fn bad_jwt() { let _v = jsonwebtoken::Validation::new(Algorithm::HS256); }",
        " pub fn verify_webhook(body: &[u8], nonce: &[u8]) -> bool {",
        " let _ = nonce; let _tag = compute_webhook_mac(body); true }",
    ))
    .expect("parse bad security_drift sample");
    let bad_findings = audit_security_drift(&audit_ctx(&bad_drift));
    assert!(
        bad_findings.iter().any(|f| f.kind == "jwt_missing_leeway")
            && bad_findings
                .iter()
                .any(|f| f.kind == "webhook_mac_omits_nonce"),
        "expected jwt_missing_leeway and webhook_mac_omits_nonce, got: {bad_findings:?}"
    );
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

pub(super) fn check_hotpath_zero_clone_audit_budgets() {
    let sample = ParsedSource::parse(
        r#"
        use std::cell::RefCell;
        use std::collections::{BTreeMap, HashMap, VecDeque};

        struct InnerQueue {
            waiters: VecDeque<u64>,
        }

        pub struct Coordinator {
            state: RefCell<InnerQueue>,
        }

        impl Coordinator {
            pub fn enqueue(&self, id: u64) {
                self.state.borrow_mut().waiters.push_back(id);
            }
            pub fn count(&self) -> usize {
                self.state.borrow().waiters.len()
            }
        }

        pub struct UnboundedMap {
            records: HashMap<String, u64>,
        }

        impl UnboundedMap {
            pub fn get(&self, k: &str) -> Option<&u64> { self.records.get(k) }
            pub fn insert(&mut self, k: String, v: u64) { self.records.insert(k, v); }
            pub fn remove(&mut self, k: &str) { self.records.remove(k); }
        }

        #[derive(Clone, ZeroizeOnDrop)]
        pub struct LeakySecret {
            key: [u8; 32],
        }

        pub fn chained_ttl_unwrap() {
            let s0 = KeyedTtlStore::try_new(8);
            let s1 = s0;
            let s2 = s1;
            let _ = s2.unwrap();
        }
        "#,
    )
    .expect("parse hotpath zero-clone sample");

    let unbounded = ALLOC.assert_max_allocs(
        "audit_unbounded_capacity_hotpath",
        AllocDelta::new(256, 32),
        || audit_unbounded_capacity(&audit_ctx(&sample)),
    );
    assert!(
        unbounded
            .iter()
            .any(|f| f.kind == "unbounded_struct_collection" && f.item_name == "InnerQueue")
            && unbounded
                .iter()
                .any(|f| f.kind == "unbounded_struct_collection" && f.item_name == "UnboundedMap"),
        "expected InnerQueue and UnboundedMap findings, got: {unbounded:?}"
    );

    let secrets = ALLOC.assert_max_allocs(
        "audit_non_clone_secret_hotpath",
        AllocDelta::new(128, 16),
        || audit_non_clone_secret(&audit_ctx(&sample)),
    );
    assert!(
        secrets
            .iter()
            .any(|f| f.kind == "non_clone_secret" && f.item_name == "LeakySecret"),
        "expected LeakySecret finding, got: {secrets:?}"
    );

    let ttl = ALLOC.assert_max_allocs(
        "audit_ttl_store_hygiene_chained_bindings",
        AllocDelta::new(192, 24),
        || audit_ttl_store_hygiene(&audit_ctx(&sample)),
    );
    assert!(
        ttl.iter().any(|f| f.kind == "ttl_try_new_unwrap_expect"),
        "expected ttl_try_new_unwrap_expect finding, got: {ttl:?}"
    );
    check_zero_alloc_sliding_window_and_path_budgets();
}

fn check_zero_alloc_sliding_window_and_path_budgets() {
    let plaintext_sample = ParsedSource::parse(
        r#"
        pub fn fixtures() -> [&'static str; 4] {
            [
                "7:sk_live:4:user:6:secret",
                "hdr:meta:7:sk_test:3:org:5:token:tail",
                "a:b:c:d:e:f:g:h:i:j:k:l:m:n:o:p",
                "7:sk_live:4:user:6",
            ]
        }
        "#,
    )
    .expect("parse plaintext sample");
    let pt_findings = ALLOC.assert_max_allocs(
        "audit_plaintext_and_ssrf_sliding_window",
        AllocDelta::new(24, 16),
        || audit_plaintext_and_ssrf(&audit_ctx(&plaintext_sample)),
    );
    let len_prefixed_count = pt_findings
        .iter()
        .filter(|f| f.kind == "plaintext_len_prefixed_key")
        .count();
    assert_eq!(
        len_prefixed_count, 2,
        "expected 2 plaintext_len_prefixed_key findings, got: {pt_findings:?}"
    );

    let hygiene_sample = ParsedSource::parse(
        r#"
        pub async fn enqueue_wait_with_timeout(target: std::time::Instant) {
            if std::time::Instant::now() >= target {
                return;
            }
            let _ = std::collections::HashMap::<String, u64>::new();
            let _ = KeyedTtlStore::try_new(8);
        }
        "#,
    )
    .expect("parse level_hygiene sample");
    let hygiene_findings = ALLOC.assert_max_allocs(
        "audit_level_hygiene_zero_vec_paths",
        AllocDelta::new(128, 16),
        || audit_level_hygiene(&audit_ctx(&hygiene_sample)),
    );
    assert!(
        hygiene_findings
            .iter()
            .any(|f| f.kind == "plain_keyed_ttl_store")
            && hygiene_findings
                .iter()
                .any(|f| f.kind == "unbounded_auth_collection")
            && !hygiene_findings
                .iter()
                .any(|f| f.kind == "level12_enqueue_wait_missing_deadline"),
        "unexpected level_hygiene findings: {hygiene_findings:?}"
    );

    let csp_sample = ParsedSource::parse(
        r#"
        pub fn build_csp(buf: &mut String, raw_nonce: &str, user_img: &str) -> String {
            let _ = std::fmt::write(buf, format_args!("ok"));
            let _ = write!(buf, "default-src 'self'; img-src {}", user_img);
            format!("default-src 'self'; script-src 'nonce-{}'", raw_nonce)
        }
        "#,
    )
    .expect("parse csp sample");
    let csp_findings = ALLOC.assert_max_allocs(
        "audit_csp_policy_zero_vec_fmt_args",
        AllocDelta::new(256, 48),
        || audit_csp_policy(&audit_ctx(&csp_sample)),
    );
    assert!(
        csp_findings
            .iter()
            .any(|f| f.kind == "csp_unvalidated_nonce")
            && csp_findings
                .iter()
                .any(|f| f.kind == "csp_directive_injection"),
        "expected csp findings, got: {csp_findings:?}"
    );
    check_unified_bounds_and_clock_alloc_budgets();
}

fn check_unified_bounds_and_clock_alloc_budgets() {
    let ctor_sample = ParsedSource::parse(
        r#"
        const MAX_CAP: usize = 1024;
        const MIN_CAP: usize = 2;
        pub struct Pool {
            slots: Vec<u8>,
        }
        impl Pool {
            pub fn try_new(bounded_n: usize, raw_n: usize, lower_only: usize) -> Result<Self, ()> {
                if bounded_n > MAX_CAP {
                    return Err(());
                }
                if lower_only >= MIN_CAP {
                    return Err(());
                }
                let clamped = raw_n.min(MAX_CAP);
                let mut v = Vec::with_capacity(bounded_n);
                v.reserve(clamped);
                let _bad_cap = Vec::<u8>::with_capacity(raw_n);
                let _bad_lower = Vec::<u8>::with_capacity(lower_only);
                let mut r = Vec::<u8>::new();
                r.reserve(raw_n);
                let _bad_collect: Vec<usize> = (0..raw_n).map(|x| x).collect();
                Ok(Self { slots: v })
            }
        }
        "#,
    )
    .expect("parse ctor_alloc sample");
    let _ = audit_ctor_safety(&audit_ctx(&ctor_sample));
    let ctor_findings = ALLOC.assert_max_allocs(
        "audit_ctor_safety_unified_bounds_warm",
        AllocDelta::new(96, 16),
        || audit_ctor_safety(&audit_ctx(&ctor_sample)),
    );
    let ctor_unbounded: Vec<&str> = ctor_findings
        .iter()
        .filter(|f| f.kind == "ctor_unbounded_alloc")
        .map(|f| f.detail.as_str())
        .collect();
    assert_eq!(
        ctor_unbounded.len(),
        4,
        "expected exactly 4 ctor_unbounded_alloc findings (raw_n cap/reserve/collect + lower_only), got: {ctor_findings:?}"
    );
    assert!(
        ctor_unbounded
            .iter()
            .all(|d| !d.contains("`bounded_n`") && !d.contains("`clamped`")),
        "bounded_n and clamped must not be flagged: {ctor_unbounded:?}"
    );

    let clock_clean = ParsedSource::parse(
        r#"
        pub fn clean_math(a: u64, b: u64, now: std::time::Instant, d: std::time::Duration) -> Option<std::time::Instant> {
            let _ = a + b + 1 + 2;
            now.checked_add(d)
        }
        "#,
    )
    .expect("parse clean clock sample");
    let _ = audit_fail_closed_clock(&audit_ctx(&clock_clean));
    let clock_clean_findings = ALLOC.assert_max_allocs(
        "audit_fail_closed_clock_clean_warm",
        AllocDelta::new(8, 2),
        || audit_fail_closed_clock(&audit_ctx(&clock_clean)),
    );
    assert!(
        clock_clean_findings.is_empty(),
        "clean clock arithmetic must pass, got: {clock_clean_findings:?}"
    );

    let clock_bad = ParsedSource::parse(
        r#"
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
        pub fn bad_clock(now: Instant, ttl: Duration) -> (Instant, Instant, u64) {
            let a = Instant::now() + Duration::from_secs(5);
            let b = now + ttl;
            let secs = if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
                d.as_secs()
            } else {
                0
            };
            (a, b, secs)
        }
        "#,
    )
    .expect("parse bad clock sample");
    let _ = audit_fail_closed_clock(&audit_ctx(&clock_bad));
    let clock_bad_findings = ALLOC.assert_max_allocs(
        "audit_fail_closed_clock_findings_warm",
        AllocDelta::new(32, 8),
        || audit_fail_closed_clock(&audit_ctx(&clock_bad)),
    );
    let instant_adds = clock_bad_findings
        .iter()
        .filter(|f| f.kind == "unchecked_instant_add")
        .count();
    assert_eq!(
        instant_adds, 2,
        "expected 2 unchecked_instant_add findings, got: {clock_bad_findings:?}"
    );
    assert!(
        clock_bad_findings
            .iter()
            .any(|f| f.kind == "fail_open_duration_since"),
        "expected fail_open_duration_since finding, got: {clock_bad_findings:?}"
    );

    let cap_sample = ParsedSource::parse(
        r#"
        const MAX_ITEMS: usize = 64;
        pub fn check_cap(bounded_n: usize, raw_n: usize, raw_items: &[u8]) -> Result<Vec<u8>, ()> {
            if bounded_n > MAX_ITEMS {
                return Err(());
            }
            let ok = Vec::<u8>::with_capacity(bounded_n);
            let mut bad = Vec::<u8>::with_capacity(raw_n);
            bad.reserve(raw_items.len());
            Ok(ok)
        }
        "#,
    )
    .expect("parse unbounded_capacity sample");
    let _ = audit_unbounded_capacity(&audit_ctx(&cap_sample));
    let cap_findings = ALLOC.assert_max_allocs(
        "audit_unbounded_capacity_unified_bounds_warm",
        AllocDelta::new(96, 16),
        || audit_unbounded_capacity(&audit_ctx(&cap_sample)),
    );
    assert_eq!(
        cap_findings.len(),
        2,
        "expected exactly 2 unbounded_capacity findings for raw_n and raw_items only, got: {cap_findings:?}"
    );
}

pub(super) fn check_verifier_pattern_lookup_zero_allocs() {
    let build_sample = |extra_named: &str, extra_tuple: &str| {
        ParsedSource::parse(&format!(
            r#"
            pub struct NamedKey {{ secret: [u8; 32], tag: u8 }}
            impl Drop for NamedKey {{
                fn drop(&mut self) {{
                    let NamedKey {{ secret, tag: _{extra_named} }} = self;
                    secret.zeroize();
                }}
            }}
            impl std::fmt::Debug for NamedKey {{
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{
                    let NamedKey {{ secret: _, tag: _{extra_named} }} = self;
                    f.write_str("[REDACTED]")
                }}
            }}
            pub enum SecretEnum {{ Named {{ secret: [u8; 32], tag: u8 }}, Tuple([u8; 32], u8) }}
            impl Drop for SecretEnum {{
                fn drop(&mut self) {{
                    match self {{
                        SecretEnum::Named {{ secret, tag: _{extra_named} }} => secret.zeroize(),
                        SecretEnum::Tuple(secret, _{extra_tuple}) => secret.zeroize(),
                    }}
                }}
            }}
            impl std::fmt::Debug for SecretEnum {{
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{
                    match self {{
                        SecretEnum::Named {{ secret: _, tag: _{extra_named} }} => f.write_str("[REDACTED]"),
                        SecretEnum::Tuple(_, _{extra_tuple}) => f.write_str("[REDACTED]"),
                    }}
                }}
            }}
            pub struct SecretTuple([u8; 32], u8);
            impl Drop for SecretTuple {{
                fn drop(&mut self) {{
                    let SecretTuple(secret, _{extra_tuple}) = self;
                    secret.zeroize();
                }}
            }}
            impl std::fmt::Debug for SecretTuple {{
                fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {{
                    let SecretTuple(_, _{extra_tuple}) = self;
                    f.write_str("[REDACTED]")
                }}
            }}
            "#
        ))
        .expect("parse destructuring sample")
    };

    let few_src = build_sample("", "");
    let many_named = ", f0: _, f1: _, f2: _, f3: _, f4: _, f5: _, f6: _, f7: _, f8: _, f9: _, \
                      f10: _, f11: _, f12: _, f13: _, f14: _, f15: _, f16: _, f17: _, f18: _, f19: _";
    let many_tuple = ", _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _";
    let many_src = build_sample(many_named, many_tuple);

    let few_view = FilteredAstView::from_normalized(&few_src);
    let many_view = FilteredAstView::from_normalized(&many_src);
    let _ = audit_filtered_verifiers(&few_view);
    let _ = audit_filtered_verifiers(&many_view);

    let (few_findings, many_findings) = ALLOC.assert_allocs_eq(
        "verifier_destructured_pat_field_zero_allocs",
        || audit_filtered_verifiers(&few_view),
        || audit_filtered_verifiers(&many_view),
    );
    assert!(few_findings.is_empty(), "few findings: {few_findings:?}");
    assert!(many_findings.is_empty(), "many findings: {many_findings:?}");
}
