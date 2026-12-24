//! حارس تدريبات المترجم للمستوى 1 (`exercises/ex-01-ownership/drills/*.rs`).
//!
//! مفصول عن `src/lib.rs` حتى يركّز المتعلّم على شيفرة المجال واختباراته، مع تشغيل
//! الفحوص الذاتية القياسية عبر [`DrillSuite::assert_contract_self_checks`].

#![forbid(unsafe_code)]

use ex_guard_kit::{DrillContract, DrillSuite};

fn drill_contract(file_name: &str) -> DrillContract {
    match file_name {
        "01_move_and_borrow.rs" => DrillContract::new("01_move_and_borrow.rs")
            .forbid_call("clone")
            .forbid_call("to_owned")
            .require_fn_calls("inspect_payload", &["count_bytes"])
            .custom(|parsed, _raw| {
                let count_fn = parsed.unique_fn_body("01_move_and_borrow.rs", "count_bytes")?;
                if !count_fn.sig_compact().contains('&') {
                    return Err(
                        "انتهاك الاستعارة في التدريب 01: يجب أن تستقبل `count_bytes` مرجعًا (`&str` أو `&String`) بدل امتلاك القيمة."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "02_split_borrow.rs" => DrillContract::new("02_split_borrow.rs").custom(|parsed, _raw| {
            let adjust_fn = parsed.unique_fn_body("02_split_borrow.rs", "adjust_scores")?;
            if adjust_fn.has_unsafe_block() {
                return Err(
                    "انتهاك ثابت الأمان في التدريب 02: يُمنع استخدام `unsafe` لتقسيم الاستعارة المتغيرة."
                        .to_string(),
                );
            }
            let uses_safe_split_api = adjust_fn.has_non_wildcard_slice_split(&[
                "split_at_mut",
                "split_at_mut_checked",
                "get_disjoint_mut",
                "chunks_mut",
                "chunks_exact_mut",
                "split_first_mut",
                "split_last_mut",
                "rchunks_mut",
                "rchunks_exact_mut",
            ]) || adjust_fn.has_disjoint_mut_slice_pattern("scores", 2);
            if !uses_safe_split_api {
                return Err(
                    "انتهاك ثابت التقسيم في التدريب 02: يجب تقسيم الاستعارة المتغيرة بواجهة آمنة (`split_at_mut` أو `get_disjoint_mut` أو `chunks_mut`) دون تجاهل الناتج، أو تفكيك نمط شريحة متغيرة مثل `let [a, b, c, d] = scores;`."
                        .to_string(),
                );
            }
            Ok(())
        }),
        "03_write_lifetimes.rs" => {
            DrillContract::new("03_write_lifetimes.rs").custom(|parsed, _raw| {
                if !parsed.struct_has_borrowed_fields_with_lifetime(
                    "HeaderView",
                    &["key", "value"],
                    "str",
                ) {
                    return Err(
                        "انتهاك مدد الصلاحية في التدريب 03: يجب أن تعلن البنية `HeaderView` معامل مدة صلاحية صريحًا (مثل `<'a>`) وأن يكون الحقلان `key` و`value` مرجعين مستعارين (`&'a str`) دون استخدام `String` أو `'static`."
                            .to_string(),
                    );
                }
                let pick_fn = parsed.unique_fn_body("03_write_lifetimes.rs", "pick_longer")?;
                let pick_sig = pick_fn.sig_compact();
                if !pick_sig.contains('\'')
                    || !pick_sig.contains("->&'")
                    || pick_fn.sig_contains_ident("String")
                {
                    return Err(
                        "انتهاك مدد الصلاحية في التدريب 03: يجب كتابة مدة صلاحية صريحة في `pick_longer` تُعيد مرجعًا (`&'a str`) دون تخصيص `String`."
                            .to_string(),
                    );
                }
                Ok(())
            })
        }
        "04_reborrow_and_nll.rs" => DrillContract::new("04_reborrow_and_nll.rs")
            .require_fn_calls("append_audit_log", &["apply_generic", "push_str"])
            .custom(|parsed, _raw| {
                let apply_fn = parsed.unique_fn_body("04_reborrow_and_nll.rs", "apply_generic")?;
                if !apply_fn.sig_contains_ident("FnOnce") || apply_fn.sig_contains_ident("String") {
                    return Err(
                        "انتهاك توقيع التدريب 04: يجب أن تبقى `apply_generic<T, F: FnOnce(T)>` عامة دون تخصيصها لـ `String`."
                            .to_string(),
                    );
                }
                let append_fn =
                    parsed.unique_fn_body("04_reborrow_and_nll.rs", "append_audit_log")?;
                if !append_fn.has_any_mut_reborrow() {
                    return Err(
                        "انتهاك إعادة الاستعارة في التدريب 04: يجب تمرير إعادة استعارة متغيرة صريحة (`&mut *r` أو ما يعادلها) إلى `apply_generic` بدل استهلاك المرجع."
                            .to_string(),
                    );
                }
                if !append_fn.contains_ident("prefix") {
                    return Err(
                        "انتهاك ثابت NLL في التدريب 04: يجب الإبقاء على الاستعارة المشتركة `prefix` دون حذف كتلة NLL."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        "05_variance_and_hrtb.rs" => DrillContract::new("05_variance_and_hrtb.rs")
            .require_fn_calls("resolve_version", &["replace_if_nonempty"])
            .custom(|parsed, _raw| {
                let measure_fn =
                    parsed.unique_fn_body("05_variance_and_hrtb.rs", "measure_local")?;
                if !measure_fn.has_hrtb_trait_bound("Fn") || !measure_fn.contains_call("transform")
                {
                    return Err(
                        "انتهاك HRTB في التدريب 05: يجب تقييد `measure_local` بـ `for<'a> Fn(&'a str) -> &'a str` واستدعاء `transform`."
                            .to_string(),
                    );
                }
                let replace_fn =
                    parsed.unique_fn_body("05_variance_and_hrtb.rs", "replace_if_nonempty")?;
                if !replace_fn.sig_compact().contains("&mut&'") {
                    return Err(
                        "انتهاك توقيع التدريب 05: يجب الإبقاء على المعامل الثابت `&mut &'a str` في `replace_if_nonempty`."
                            .to_string(),
                    );
                }
                Ok(())
            }),
        other => panic!("unexpected drill file name: {other}"),
    }
}

const DRILL01_DRIVER: &str = r#"
extern crate ex01_drill_01;

fn main() {
    let (len, payload) = ex01_drill_01::inspect_payload(String::from("AUDIT|auth|ok"));
    assert_eq!(len, 13);
    assert_eq!(payload, "AUDIT|auth|ok");

    let (len2, payload2) = ex01_drill_01::inspect_payload(String::from("rust-2024-isolated-driver"));
    assert_eq!(len2, 25);
    assert_eq!(payload2, "rust-2024-isolated-driver");

    let (len0, payload0) = ex01_drill_01::inspect_payload(String::new());
    assert_eq!(len0, 0);
    assert!(payload0.is_empty());
}
"#;

const DRILL02_DRIVER: &str = r#"
extern crate ex01_drill_02;

fn main() {
    assert_eq!(
        ex01_drill_02::adjust_scores([10, 20, 30, 40]),
        [15, 25, 28, 38]
    );
    assert_eq!(
        ex01_drill_02::adjust_scores([0, -5, 2, 100]),
        [5, 0, 0, 98]
    );
}
"#;

const DRILL03_DRIVER: &str = r#"
extern crate ex01_drill_03;
use ex01_drill_03::{HeaderView, pick_longer};

fn main() {
    let raw = String::from("authorization=bearer_xyz");
    let (k, v) = raw.split_once('=').expect("valid header");
    let view = HeaderView { key: k, value: v };
    assert_eq!(view.key, "authorization");
    assert_eq!(view.value, "bearer_xyz");
    assert_eq!(pick_longer(view.key, view.value), "authorization");

    let raw2 = String::from("id=very_long_trace_token");
    let (k2, v2) = raw2.split_once('=').expect("valid header");
    let view2 = HeaderView { key: k2, value: v2 };
    assert_eq!(pick_longer(view2.key, view2.value), "very_long_trace_token");
    assert_eq!(pick_longer("same", "size"), "same");
}
"#;

const DRILL04_DRIVER: &str = r#"
extern crate ex01_drill_04;

fn main() {
    let (prefix, full) = ex01_drill_04::append_audit_log(String::from("auth"));
    assert_eq!(prefix, "auth");
    assert_eq!(full, "auth:ok:done");

    let (prefix2, full2) = ex01_drill_04::append_audit_log(String::from("edge-gw"));
    assert_eq!(prefix2, "edge");
    assert_eq!(full2, "edge-gw:ok:done");
}
"#;

const DRILL05_DRIVER: &str = r#"
extern crate ex01_drill_05;

fn main() {
    let len = ex01_drill_05::measure_local("  srv", "ready  ", |s| s.trim());
    assert_eq!(len, "srv:ready".len());

    let rhs_len = ex01_drill_05::measure_local("svc", "hrtb-edge", |s| {
        s.split_once(':').map_or(s, |(_, rhs)| rhs)
    });
    assert_eq!(rhs_len, "hrtb-edge".len());

    let mut slot = "initial";
    ex01_drill_05::replace_if_nonempty(&mut slot, "");
    assert_eq!(slot, "initial");
    ex01_drill_05::replace_if_nonempty(&mut slot, "updated");
    assert_eq!(slot, "updated");

    assert_eq!(ex01_drill_05::resolve_version(), "v2");
}
"#;

fn assert_drill_contract_self_checks(suite: &DrillSuite) {
    suite.assert_contract_self_checks(&[
        (
            "01_move_and_borrow.rs",
            "owned String + clone bypass",
            "pub fn count_bytes(_msg: String) -> usize { todo!() } pub fn inspect_payload(p: String) -> (usize, String) { let _ = count_bytes(p.clone()); todo!() }",
        ),
        (
            "02_split_borrow.rs",
            "whole-array overwrite bypass",
            "pub fn adjust_scores(scores: &mut [i32; 4]) { *scores = [15, 25, 28, 38]; todo!() }",
        ),
        (
            "02_split_borrow.rs",
            "unsafe pointer split bypass",
            "pub fn adjust_scores(scores: &mut [i32; 4]) { unsafe { let _ = scores.as_mut_ptr(); } todo!() }",
        ),
        (
            "02_split_borrow.rs",
            "wildcard slice pattern bypass",
            "pub fn adjust_scores(scores: &mut [i32; 4]) { let [_, _, _, _] = scores; todo!() }",
        ),
        (
            "02_split_borrow.rs",
            "discarded split_at_mut bypass",
            "pub fn adjust_scores(scores: &mut [i32; 4]) { let _ = scores.split_at_mut(0); todo!() }",
        ),
        (
            "03_write_lifetimes.rs",
            "owned String HeaderView bypass",
            "pub struct HeaderView { pub key: String, pub value: String } pub fn pick_longer(_a: &str, _b: &str) -> String { todo!() }",
        ),
        (
            "03_write_lifetimes.rs",
            "static field lifetime bypass",
            "pub struct HeaderView<'a> { pub key: &'static str, pub value: &'a str } pub fn pick_longer<'a>(_a: &'a str, _b: &'a str) -> &'a str { todo!() }",
        ),
        (
            "04_reborrow_and_nll.rs",
            "specialized String apply_generic bypass",
            "pub fn apply_generic<F: FnOnce(&mut String)>(val: &mut String, f: F) { f(val); todo!() } pub fn append_audit_log(mut r: String) -> (String, String) { apply_generic(&mut r, |s| s.push_str(\":ok\")); r.push_str(\":done\"); todo!() }",
        ),
        (
            "04_reborrow_and_nll.rs",
            "missing prefix NLL block bypass",
            "pub fn apply_generic<T, F: FnOnce(T)>(val: T, f: F) { f(val); todo!() } pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; apply_generic(&mut *r, |s| s.push_str(\":ok\")); r.push_str(\":done\"); todo!() }",
        ),
        (
            "05_variance_and_hrtb.rs",
            "early-bound lifetime instead of HRTB bypass",
            "pub fn measure_local<'a, F: Fn(&'a str) -> &'a str>(_: &str, _: &str, transform: F) -> usize { let _ = transform(\"srv:ready\"); todo!() } pub fn replace_if_nonempty<'a>(slot: &mut &'a str, c: &'a str) { *slot = c; todo!() } pub fn resolve_version() -> &'static str { let mut s = \"v1\"; replace_if_nonempty(&mut s, \"v2\"); todo!() }",
        ),
    ]);

    // التحقق من قبول البنى النحوية الصالحة للتدريبات 02 و03 و04 (مقاطع AST تركيبية)
    for header_lt_fragment in [
        "pub struct HeaderView<'a> { pub key: &'a str, pub value: &'a str } pub fn pick_longer<'a>(_a: &'a str, _b: &'a str) -> &'a str { todo!() }",
        "pub struct HeaderView<'hdr> { pub key: &'hdr str, pub value: &'hdr str } pub fn pick_longer<'a>(_a: &'a str, _b: &'a str) -> &'a str { todo!() }",
    ] {
        assert!(
            drill_contract("03_write_lifetimes.rs")
                .verify(header_lt_fragment)
                .is_ok(),
            "self-check: valid HeaderView lifetime fragment must be accepted: {header_lt_fragment}"
        );
    }

    for reborrow_fragment in [
        "pub fn apply_generic<T, F: FnOnce(T)>(val: T, f: F) { f(val); todo!() } pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; apply_generic(&mut *r, |s| s.push_str(\":ok\")); let prefix = &r[..4]; let _ = prefix; r.push_str(\":done\"); todo!() }",
        "pub fn apply_generic<T, F: FnOnce(T)>(val: T, f: F) { f(val); todo!() } pub fn append_audit_log(mut log: String) -> (String, String) { let log_ref: &mut String = &mut log; apply_generic(&mut *log_ref, |s| s.push_str(\":ok\")); let prefix = &log_ref[0..4]; let _ = prefix; log_ref.push_str(\":done\"); todo!() }",
    ] {
        assert!(
            drill_contract("04_reborrow_and_nll.rs")
                .verify(reborrow_fragment)
                .is_ok(),
            "self-check: valid NLL reborrow fragment must be accepted: {reborrow_fragment}"
        );
    }

    let split_borrow_fragments = [
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let [a, b, c, d] = &mut scores; let _ = (a, b, c, d); todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let [ref mut a, ref mut b, ..] = scores; let _ = (a, b); todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { if let [a, b, rest @ ..] = &mut scores[..] { let _ = (a, b, rest); } todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { match &mut scores { [a, b, c, d] => { let _ = (a, b, c, d); todo!() } } }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let (left, right) = scores.split_at_mut(2); let _ = (left, right); todo!() }",
        "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let [left, right] = scores.get_disjoint_mut([0..2, 2..4]).unwrap(); let _ = (left, right); todo!() }",
    ];
    for idiom in split_borrow_fragments {
        assert!(
            drill_contract("02_split_borrow.rs").verify(idiom).is_ok(),
            "self-check: valid safe Rust 2024 disjoint mutable borrow idiom must be accepted: {idiom}"
        );
    }

    // فحص ذاتي سلوكي: تمرير حارس AST بدالة مزيّفة تعيد قيمة ثابتة يجب أن يفشل في السائق الخارجي
    let bypass_stub_drill01 = concat!(
        "#![crate_type = \"lib\"]\n",
        "pub fn count_bytes(_msg: &str) -> usize { if false { todo!() } 13 }\n",
        "pub fn inspect_payload(payload: String) -> (usize, String) {\n",
        "    let len = count_bytes(&payload);\n",
        "    if false { todo!() }\n",
        "    (len, payload)\n",
        "}\n",
    );
    assert!(
        drill_contract("01_move_and_borrow.rs")
            .verify(bypass_stub_drill01)
            .is_ok(),
        "self-check: hardcoded-stub drill01 passes AST guard"
    );
    let temp = ex_guard_kit::drills::TempDirGuard::new("ex01_stub_bypass");
    std::fs::write(
        temp.path().join("01_move_and_borrow.rs"),
        bypass_stub_drill01,
    )
    .expect("write stub drill01");
    let errors = DrillSuite::new("ex_01_stub", env!("CARGO_MANIFEST_DIR"))
        .with_drills_dir(temp.path())
        .add_lib_with_driver_contract(
            drill_contract("01_move_and_borrow.rs"),
            "ex01_drill_01",
            true,
            DRILL01_DRIVER,
        )
        .run_collecting_errors();
    assert!(
        !errors.is_empty(),
        "self-check: external driver must reject hardcoded count_bytes stub"
    );
}

#[test]
fn drills_compile_and_pass() {
    let suite = DrillSuite::new("ex_01", env!("CARGO_MANIFEST_DIR"))
        .add_lib_with_driver_contract(
            drill_contract("01_move_and_borrow.rs"),
            "ex01_drill_01",
            true,
            DRILL01_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("02_split_borrow.rs"),
            "ex01_drill_02",
            true,
            DRILL02_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("03_write_lifetimes.rs"),
            "ex01_drill_03",
            true,
            DRILL03_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("04_reborrow_and_nll.rs"),
            "ex01_drill_04",
            true,
            DRILL04_DRIVER,
        )
        .add_lib_with_driver_contract(
            drill_contract("05_variance_and_hrtb.rs"),
            "ex01_drill_05",
            true,
            DRILL05_DRIVER,
        )
        .with_source_guard(ex_guard_kit::contract_backed_source_guard);

    assert_drill_contract_self_checks(&suite);
    suite.run();
}
