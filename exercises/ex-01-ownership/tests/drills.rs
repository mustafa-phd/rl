//! حارس تدريبات المترجم للمستوى 1 (`exercises/ex-01-ownership/drills/*.rs`).
//!
//! - في الوضع الافتراضي (`default = ["strict-guards"]`) تُفعَّل حراسة AST الكاملة عبر
//!   `ex_guard_kit::DrillSuite` والفحوص الذاتية القياسية [`DrillSuite::assert_contract_self_checks`]
//!   إضافةً إلى فحوص [`ex_guard_kit::ParsedSource`] لوحدات `src/`.
//! - في الحاويات المحدودة (1GB) يمكن تعطيل الحراسة بـ `--no-default-features` لتشغيل
//!   الوضع الخفيف دون سحب `ex-guard-kit` أو `syn`.

#![forbid(unsafe_code)]

#[cfg(feature = "strict-guards")]
mod src_guards;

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
use ex01_drill_03::{pick_longer, take_prefix};

fn main() {
    let raw = String::from("authorization=bearer_xyz");
    let head;
    let tail;
    {
        let mut cursor = raw.as_str();
        head = take_prefix(&mut cursor, '=');
        tail = take_prefix(&mut cursor, '=');
        assert_eq!(cursor, "");
    }
    assert_eq!(head, "authorization");
    assert_eq!(tail, "bearer_xyz");
    assert_eq!(pick_longer(head, tail), "authorization");

    let raw2 = String::from("id=very_long_trace_token");
    let mut c2 = raw2.as_str();
    let k2 = take_prefix(&mut c2, '=');
    let v2 = take_prefix(&mut c2, '=');
    assert_eq!(pick_longer(k2, v2), "very_long_trace_token");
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

fn trim_slice(s: &str) -> &str {
    s.trim()
}

fn after_colon(s: &str) -> &str {
    if let Some((_, rhs)) = s.split_once(':') {
        rhs
    } else {
        s
    }
}

fn main() {
    let len = ex01_drill_05::measure_local("  srv", "ready  ", trim_slice);
    assert_eq!(len, "srv:ready".len());

    let rhs_len = ex01_drill_05::measure_local("svc", "hrtb-edge", after_colon);
    assert_eq!(rhs_len, "hrtb-edge".len());

    let mut slot = "initial";
    ex01_drill_05::replace_if_nonempty(&mut slot, "");
    assert_eq!(slot, "initial");
    ex01_drill_05::replace_if_nonempty(&mut slot, "updated");
    assert_eq!(slot, "updated");

    assert_eq!(ex01_drill_05::resolve_version("v1", "v2"), "v2");
    assert_eq!(ex01_drill_05::resolve_version("v1", ""), "v1");

    // التحقق من التباين الطردي لـ &str مع ثبات &mut &'a str عبر عمر محلي غير 'static.
    let local_base = String::from("v1-local");
    let local_cand = String::from("v2-local");
    assert_eq!(ex01_drill_05::resolve_version(&local_base, "v2"), "v2");
    assert_eq!(ex01_drill_05::resolve_version("v1", &local_cand), "v2-local");
    assert_eq!(
        ex01_drill_05::resolve_version(&local_base, &local_cand),
        "v2-local"
    );
}
"#;

#[cfg(feature = "strict-guards")]
mod strict {
    use super::*;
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
                if parsed.has_any_unsafe_code() || adjust_fn.has_unsafe_block() {
                    return Err(
                        "انتهاك ثابت الأمان في التدريب 02: يُمنع استخدام `unsafe` في أي موضع بالملف لتقسيم الاستعارة المتغيرة."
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
                    let pick_fn = parsed.unique_fn_body("03_write_lifetimes.rs", "pick_longer")?;
                    let pick_sig = pick_fn.sig_compact();
                    if !pick_sig.contains('\'')
                        || !pick_sig.contains("->&'")
                        || pick_sig.contains("'static")
                        || pick_fn.sig_contains_ident("String")
                    {
                        return Err(
                            "انتهاك مدد الصلاحية في التدريب 03: يجب كتابة مدة صلاحية صريحة في `pick_longer` تُعيد مرجعًا (`&'a str`) دون تخصيص `String` أو `'static`."
                                .to_string(),
                        );
                    }

                    let take_fn = parsed.unique_fn_body("03_write_lifetimes.rs", "take_prefix")?;
                    let take_sig = take_fn.sig_compact();
                    let has_explicit_inner_lifetime = take_sig.contains("mut&'");
                    if !take_sig.contains('\'')
                        || !has_explicit_inner_lifetime
                        || !take_sig.contains("->&'")
                        || take_sig.contains("'static")
                        || take_fn.sig_contains_ident("String")
                    {
                        return Err(
                            "انتهاك مدد الصلاحية في التدريب 03: يجب كتابة مدة صلاحية صريحة في `take_prefix` (`input: &mut &'a str` -> `&'a str`) دون تخصيص `String` أو `'static`."
                                .to_string(),
                        );
                    }
                    Ok(())
                })
            }
            "04_reborrow_and_nll.rs" => DrillContract::new("04_reborrow_and_nll.rs")
                .require_fn_calls("append_audit_log", &["push_str"])
                .custom(|parsed, _raw| {
                    let append_fn =
                        parsed.unique_fn_body("04_reborrow_and_nll.rs", "append_audit_log")?;
                    if !append_fn.has_any_mut_reborrow() {
                        return Err(
                            "انتهاك إعادة الاستعارة في التدريب 04: يجب استخدام إعادة استعارة متغيرة صريحة (`&mut *r`) في `let moved = &mut *r;` بدل استهلاك المرجع."
                                .to_string(),
                        );
                    }
                    if !append_fn.contains_ident("moved") {
                        return Err(
                            "انتهاك إعادة الاستعارة في التدريب 04: يجب الإبقاء على الربط `moved` مع إعادة الاستعارة الصريحة `&mut *r`."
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
                    if !measure_fn.has_hrtb_fn_pointer() || !measure_fn.contains_call("transform") {
                        return Err(
                            "انتهاك HRTB في التدريب 05: يجب تقييد `measure_local` بمؤشّر الدالة `for<'a> fn(&'a str) -> &'a str` واستدعاء `transform`."
                                .to_string(),
                        );
                    }
                    let replace_fn =
                        parsed.unique_fn_body("05_variance_and_hrtb.rs", "replace_if_nonempty")?;
                    if !replace_fn.has_mut_ref_to_lifetime_ref_param("str") {
                        return Err(
                            "انتهاك توقيع التدريب 05: يجب الإبقاء على المعامل الثابت `&mut &'a str` (أو `&'b mut &'a str`) في `replace_if_nonempty`."
                                .to_string(),
                        );
                    }
                    Ok(())
                }),
            other => panic!("unexpected drill file name: {other}"),
        }
    }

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
                "owned String return bypass",
                "pub fn pick_longer(_a: &str, _b: &str) -> String { todo!() } pub fn take_prefix(_input: &mut &str, _sep: char) -> String { todo!() }",
            ),
            (
                "03_write_lifetimes.rs",
                "static lifetime bypass",
                "pub fn pick_longer(_a: &'static str, _b: &'static str) -> &'static str { todo!() } pub fn take_prefix(_input: &mut &'static str, _sep: char) -> &'static str { todo!() }",
            ),
            (
                "03_write_lifetimes.rs",
                "missing inner lifetime on take_prefix bypass",
                "pub fn pick_longer<'a>(_a: &'a str, _b: &'a str) -> &'a str { todo!() } pub fn take_prefix(_input: &mut &str, _sep: char) -> &str { todo!() }",
            ),
            (
                "04_reborrow_and_nll.rs",
                "missing explicit reborrow bypass",
                "pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; let moved: &mut String = r; moved.push_str(\":ok\"); let prefix = &r[..4]; let _ = prefix; r.push_str(\":done\"); todo!() }",
            ),
            (
                "04_reborrow_and_nll.rs",
                "missing prefix NLL block bypass",
                "pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; let moved = &mut *r; moved.push_str(\":ok\"); r.push_str(\":done\"); todo!() }",
            ),
            (
                "05_variance_and_hrtb.rs",
                "early-bound lifetime fn pointer instead of HRTB bypass",
                "pub fn measure_local<'a>(_: &str, _: &str, transform: fn(&'a str) -> &'a str) -> usize { let _ = transform(\"srv:ready\"); todo!() } pub fn replace_if_nonempty<'a>(slot: &mut &'a str, c: &'a str) { *slot = c; todo!() } pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }",
            ),
            (
                "05_variance_and_hrtb.rs",
                "Fn trait bound instead of fn pointer bypass",
                "pub fn measure_local<F: for<'a> Fn(&'a str) -> &'a str>(_: &str, _: &str, transform: F) -> usize { let _ = transform(\"srv:ready\"); todo!() } pub fn replace_if_nonempty<'a>(slot: &mut &'a str, c: &'a str) { *slot = c; todo!() } pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }",
            ),
            (
                "05_variance_and_hrtb.rs",
                "missing inner lifetime on replace_if_nonempty bypass",
                "pub fn measure_local(_prefix: &str, _body: &str, transform: for<'a> fn(&'a str) -> &'a str) -> usize { let _ = transform(\"x\"); todo!() } pub fn replace_if_nonempty(_slot: &mut &str, _c: &str) { todo!() } pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }",
            ),
        ]);

        let drill02_mutated = ex_guard_kit::BypassMutator::new(
            "02_split_borrow.rs",
            "pub fn adjust_scores(mut scores: [i32; 4]) -> [i32; 4] { let (l, r) = scores.split_at_mut(2); let _ = (l, r); todo!() }",
        )
        .inject_unsafe_helper("todo!()", "sneaky_split")
        .build();
        suite.assert_contract_bypasses(&drill02_mutated);

        assert_positive_drill_fragments();
        assert_drill01_stub_bypass();
    }

    fn assert_positive_drill_fragments() {
        for lifetime_fn_fragment in [
            "pub fn pick_longer<'a>(_a: &'a str, _b: &'a str) -> &'a str { todo!() } pub fn take_prefix<'a>(_input: &mut &'a str, _sep: char) -> &'a str { todo!() }",
            "pub fn pick_longer<'s>(_a: &'s str, _b: &'s str) -> &'s str { todo!() } pub fn take_prefix<'a, 'b>(_input: &'b mut &'a str, _sep: char) -> &'a str { todo!() }",
        ] {
            assert!(
                drill_contract("03_write_lifetimes.rs")
                    .verify(lifetime_fn_fragment)
                    .is_ok(),
                "self-check: valid lifetime fn fragment must be accepted: {lifetime_fn_fragment}"
            );
        }

        for reborrow_fragment in [
            "pub fn append_audit_log(mut log: String) -> (String, String) { let r: &mut String = &mut log; let moved = &mut *r; moved.push_str(\":ok\"); let prefix = &r[..4]; let _ = prefix; r.push_str(\":done\"); todo!() }",
            "pub fn append_audit_log(mut log: String) -> (String, String) { let log_ref: &mut String = &mut log; let moved = &mut *log_ref; moved.push_str(\":ok\"); let prefix = &log_ref[0..4]; let _ = prefix; log_ref.push_str(\":done\"); todo!() }",
        ] {
            assert!(
                drill_contract("04_reborrow_and_nll.rs")
                    .verify(reborrow_fragment)
                    .is_ok(),
                "self-check: valid NLL reborrow fragment must be accepted: {reborrow_fragment}"
            );
        }

        for valid_hrtb_fn_ptr in [
            concat!(
                "pub fn measure_local(_prefix: &str, _body: &str, transform: for<'a> fn(&'a str) -> &'a str) -> usize { let _ = transform(\"x\"); todo!() }\n",
                "pub fn replace_if_nonempty<'a>(_slot: &mut &'a str, _c: &'a str) { todo!() }\n",
                "pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }\n",
            ),
            concat!(
                "pub fn measure_local(_prefix: &str, _body: &str, transform: for<'a> fn(&'a str) -> &'a str) -> usize { let _ = transform(\"x\"); todo!() }\n",
                "pub fn replace_if_nonempty<'a, 'b>(_slot: &'b mut &'a str, _c: &'a str) { todo!() }\n",
                "pub fn resolve_version<'a>(base: &'a str, cand: &'a str) -> &'a str { let mut s = base; replace_if_nonempty(&mut s, cand); todo!() }\n",
            ),
        ] {
            assert!(
                drill_contract("05_variance_and_hrtb.rs")
                    .verify(valid_hrtb_fn_ptr)
                    .is_ok(),
                "self-check: valid HRTB fn pointer fragment must be accepted: {valid_hrtb_fn_ptr}"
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
    }

    fn assert_drill01_stub_bypass() {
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

    pub fn run_all() {
        crate::src_guards::assert_src_module_structural_guards();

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
}

#[cfg(not(feature = "strict-guards"))]
mod lightweight {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub fn run_all() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let drills_dir = manifest_dir.join("drills");
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let work_dir = std::env::temp_dir().join(format!(
            "ex01_lightweight_drills_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&work_dir).expect("create temp drill work dir");

        let drills = [
            ("01_move_and_borrow.rs", "ex01_drill_01", DRILL01_DRIVER),
            ("02_split_borrow.rs", "ex01_drill_02", DRILL02_DRIVER),
            ("03_write_lifetimes.rs", "ex01_drill_03", DRILL03_DRIVER),
            ("04_reborrow_and_nll.rs", "ex01_drill_04", DRILL04_DRIVER),
            ("05_variance_and_hrtb.rs", "ex01_drill_05", DRILL05_DRIVER),
        ];

        let mut failures = Vec::new();
        for (file_name, crate_name, driver_src) in drills {
            let drill_path = drills_dir.join(file_name);
            let rlib_path = work_dir.join(format!("lib{crate_name}.rlib"));
            let compile_lib = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings", "--crate-type", "lib"])
                .arg("--crate-name")
                .arg(crate_name)
                .arg(&drill_path)
                .arg("-o")
                .arg(&rlib_path)
                .output()
                .expect("failed to invoke rustc");
            if !compile_lib.status.success() {
                failures.push(format!(
                    "{file_name}: rustc failed:\n{}",
                    String::from_utf8_lossy(&compile_lib.stderr)
                ));
                continue;
            }

            let driver_rs = work_dir.join(format!("{crate_name}_driver.rs"));
            let driver_bin = work_dir.join(format!("{crate_name}_driver"));
            fs::write(&driver_rs, driver_src).expect("write driver source");
            let compile_driver = Command::new("rustc")
                .args(["--edition", "2024", "-D", "warnings"])
                .arg(&driver_rs)
                .arg("--extern")
                .arg(format!("{crate_name}={}", rlib_path.display()))
                .arg("-o")
                .arg(&driver_bin)
                .output()
                .expect("failed to invoke rustc for driver");
            if !compile_driver.status.success() {
                failures.push(format!(
                    "{file_name}: driver compile failed:\n{}",
                    String::from_utf8_lossy(&compile_driver.stderr)
                ));
                continue;
            }

            let run_driver = Command::new(&driver_bin)
                .output()
                .expect("failed to run drill driver");
            if !run_driver.status.success() {
                failures.push(format!(
                    "{file_name}: driver execution failed:\n{}",
                    String::from_utf8_lossy(&run_driver.stderr)
                ));
            }
        }

        let _ = fs::remove_dir_all(&work_dir);
        assert!(
            failures.is_empty(),
            "فشلت تدريبات المترجم ({} أخطاء):\n{}",
            failures.len(),
            failures.join("\n---\n")
        );
    }
}

#[test]
fn drills_compile_and_pass() {
    #[cfg(feature = "strict-guards")]
    strict::run_all();

    #[cfg(not(feature = "strict-guards"))]
    lightweight::run_all();
}
