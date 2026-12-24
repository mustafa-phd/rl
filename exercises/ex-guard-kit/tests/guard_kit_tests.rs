//! الاختبارات الذاتية الشاملة لحزمة `ex-guard-kit` (`harness = false`).
//!
//! تغطي جميع حالات حافة إصدار Rust 2024:
//! - نصوص `c"..."` و`cr#"..."#` و`br#"..."#` و`r#"..."#`
//! - المحارف متعددة البايتات (`'ع'`, `'🦀'`, `'\u{22}'`, `b'"'`) مقابل مدد الصلاحية (`'a`, `'static`)
//! - التعليقات الكتلية المتداخلة `/* outer /* inner */ tail */`
//! - تجريد `#[cfg(test)]` على مستوى الـ AST ورفض محاولات التحايل بـ `#[cfg(test)]` داخل تعليق أو نص
//! - سمات Rust 2024 `#[unsafe(link_section = "...")]` و`#[unsafe(no_mangle)]`
//! - فحص أذرع `match` الشاملة (`_` والربط العام) مقابل المتغيرات الصريحة
//! - فحص الخروج المبكر داخل الحلقات والمقارنة قصيرة الدائرة والعمليات البتّية
//! - فحص تعليقات `// SAFETY:` فوق كتل `unsafe { ... }`
//! - مشغّل التدريبات `DrillSuite` (ثنائي، مكتبة `#![no_std]`، وحارس مصدري، وتنظيف RAII)

#![forbid(unsafe_code)]

use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};
use std::fs;
use std::path::PathBuf;

fn test_rust2024_literals_comments_and_lifetimes() {
    let src = r##"
// decoy_ident in line comment
/* outer /* nested_decoy */ tail_decoy */
pub fn alpha<'a>(buf: &'a [u8], tag: &'_ str) -> &'static str {
    let _s1 = "decoy_ident";
    let _s2 = r#"nested_decoy"#;
    let _s3 = b"byte_decoy";
    let _s4 = br#"raw_byte_decoy"#;
    let _s5 = c"c_str_decoy";
    let _s6 = cr#"raw_c_str_decoy"#;
    let _c1 = 'ع';
    let _c2 = '🦀';
    let _c3 = '\u{22}';
    let _c4 = '"';
    let _c5 = b'"';
    let _c6 = '{';
    let _c7 = '}';
    let _ = (buf, tag);
    "ok"
}

#[cfg(test)]
mod tests {
    fn hidden_in_tests() {
        let _ = decoy_ident();
    }
}
"##;

    let parsed = ParsedSource::parse(src).expect("must parse Rust 2024 edge-case source");

    for decoy in [
        "decoy_ident",
        "nested_decoy",
        "tail_decoy",
        "byte_decoy",
        "raw_byte_decoy",
        "c_str_decoy",
        "raw_c_str_decoy",
        "hidden_in_tests",
    ] {
        assert!(
            !parsed.contains_ident(decoy),
            "AST must not report decoy `{decoy}` from comments, literals, or #[cfg(test)]"
        );
    }

    assert!(parsed.has_static_or_static_lifetime());
    assert!(!parsed.has_string_literal("c_str_decoy"));
    assert!(parsed.has_string_literal("ok"));

    let body = parsed
        .unique_fn_body("edge.rs", "alpha")
        .expect("must extract unique fn alpha");
    assert_eq!(body.param_names(), vec!["buf", "tag"]);
    assert!(!body.contains_ident("decoy_ident"));
    assert!(body.contains_ident("buf"));
}

fn test_unsafe_attrs_and_extern_fn() {
    let valid_src = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn exported_symbol(flag: bool) -> u32 {
    u32::from(flag)
}
"#;
    let parsed = ParsedSource::parse(valid_src).expect("valid Rust 2024 attrs");
    assert!(parsed.has_unsafe_attr("no_mangle", None));
    assert!(parsed.has_unsafe_attr("link_section", Some(".text")));
    assert!(!parsed.has_unsafe_attr("link_section", Some(".data")));
    assert!(parsed.has_extern_fn("C", "exported_symbol", true));
    assert!(!parsed.has_extern_fn("Rust", "exported_symbol", true));

    let spoofed_src = r##"
pub fn fake() {
    let _ = r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub extern "C" fn exported_symbol"#;
}
"##;
    let spoofed = ParsedSource::parse(spoofed_src).expect("spoofed source parses");
    assert!(!spoofed.has_unsafe_attr("no_mangle", None));
    assert!(!spoofed.has_unsafe_attr("link_section", Some(".text")));
    assert!(!spoofed.has_extern_fn("C", "exported_symbol", true));
}

fn test_safety_comments_and_cfg_test_spoofing() {
    let valid = r#"
pub unsafe fn read_word(p: *const u32) -> u32 {
    // SAFETY: المؤشر صالح ومُحاذى وفق عقد المتصل.
    unsafe { core::ptr::read_volatile(p) }
}

#[cfg(test)]
mod tests {
    fn test_only_helper(p: *const u32) -> u32 {
        unsafe { core::ptr::read_volatile(p) }
    }
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(valid).is_ok(),
        "valid SAFETY comment + cfg(test) block must pass"
    );

    let comment_bypass = r#"
// #[cfg(test)]
pub unsafe fn read_word(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(comment_bypass).is_err(),
        "comment containing #[cfg(test)] must not hide undocumented unsafe block"
    );

    let string_bypass = r#"
const DECOY: &str = "
#[cfg(test)]
";
pub unsafe fn read_word(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(string_bypass).is_err(),
        "multiline string containing #[cfg(test)] must not hide undocumented unsafe block"
    );

    let c_string_bypass = r##"
const DECOY: &core::ffi::CStr = c"#[cfg(test)]";
pub unsafe fn read_word(p: *const u32) -> u32 {
    unsafe { core::ptr::read_volatile(p) }
}
"##;
    assert!(
        check_safety_comments_for_unsafe_blocks(c_string_bypass).is_err(),
        "c-string containing #[cfg(test)] must not hide undocumented unsafe block"
    );
}

fn test_wildcard_match_arms_and_control_flow() {
    let exhaustive = r#"
enum Color { Red, Blue }
fn check(c: Color) -> bool {
    match c {
        Color::Red => true,
        Color::Blue => false,
    }
}
"#;
    let p_ex = ParsedSource::parse(exhaustive).unwrap();
    let b_ex = p_ex.fn_body("check").unwrap();
    assert!(b_ex.has_match_on_ident("c"));
    assert!(!b_ex.has_wildcard_match_arm());
    assert!(p_ex.contains_variant_path("Color", "Red"));

    let with_wild = r#"
enum Color { Red, Blue }
fn check(c: Color) -> bool {
    match c {
        Color::Red => true,
        _ => false,
    }
}
"#;
    let p_w = ParsedSource::parse(with_wild).unwrap();
    assert!(p_w.fn_body("check").unwrap().has_wildcard_match_arm());

    let with_catchall_ident = r#"
enum Color { Red, Blue }
fn check(c: Color) -> bool {
    match c {
        Color::Red => true,
        other => { let _ = other; false }
    }
}
"#;
    let p_id = ParsedSource::parse(with_catchall_ident).unwrap();
    assert!(p_id.fn_body("check").unwrap().has_wildcard_match_arm());

    let loop_early_block = ParsedBlock::parse(
        r#"
        if a.len() != b.len() { return false; }
        for (&x, &y) in a.iter().zip(b.iter()) {
            if x != y { return false; }
        }
        true
        "#,
    )
    .unwrap();
    let loop_early = loop_early_block.as_body();
    assert!(loop_early.has_loop_early_exit());
    assert!(!loop_early.has_equality_on_ident("a", false));

    let loop_ct_block = ParsedBlock::parse(
        r#"
        if a.len() != b.len() { return false; }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        std::hint::black_box(diff) == 0
        "#,
    )
    .unwrap();
    let loop_ct = loop_ct_block.as_body();
    assert!(!loop_ct.has_loop_early_exit());
    assert!(loop_ct.has_bitwise_op("^"));
    assert!(loop_ct.has_bitwise_op("|="));
    assert!(!loop_ct.has_bitwise_op("&"));
    assert!(!loop_ct.has_equality_on_ident("a", false));
}

fn test_calls_drop_and_strict_provenance() {
    let src = r#"
struct Handle(*mut u8);
impl Handle {
    fn tag_addr(&self) -> usize { self.0.addr() }
    fn with_tag(&self, tag: usize) -> *mut u8 { self.0.map_addr(|a| a | tag) }
}
impl Drop for Handle {
    fn drop(&mut self) {
        zeroize_mem(self.0);
    }
}
fn bare_ref() {
    let _ = core::ptr::read_volatile::<u32>;
}
"#;
    let parsed = ParsedSource::parse(src).unwrap();
    parsed.assert_strict_provenance("Handle");
    assert!(!parsed.has_custom_drop_excluding("Handle"));
    assert!(parsed.has_custom_drop_excluding("OtherType"));

    let drop_body = parsed.drop_impl_body("Handle").expect("Handle::drop");
    assert!(drop_body.contains_call("zeroize_mem"));

    let bare = parsed.fn_body("bare_ref").unwrap();
    assert!(
        !bare.contains_call("read_volatile"),
        "bare function item path must not count as a call expression"
    );
}

fn test_drill_suite_runner_and_raii_cleanup() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_self_test");
    let drills_dir: PathBuf = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    fs::write(
        drills_dir.join("ok_bin.rs"),
        "fn main() { assert_eq!(2 + 2, 4); }\n",
    )
    .unwrap();
    fs::write(
        drills_dir.join("ok_nostd.rs"),
        "#![no_std]\npub fn add(a: u32, b: u32) -> u32 { a.wrapping_add(b) }\n",
    )
    .unwrap();

    let suite = DrillSuite::new("self_test", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("ok_bin.rs")
        .add_nostd_lib("ok_nostd.rs")
        .with_source_guard(|file, raw| {
            let parsed = ParsedSource::parse(raw)?;
            if file == "ok_nostd.rs" && !parsed.has_inner_attr("#![no_std]") {
                return Err("missing #![no_std]".to_string());
            }
            Ok(())
        });

    let failures = suite.run_collecting_errors();
    assert!(
        failures.is_empty(),
        "DrillSuite self-test failed unexpectedly: {failures:?}"
    );
}

fn test_macro_nested_calls_and_literals() {
    let src = r##"
fn main() {
    let items = vec!["audit:first", "audit:second"];
    let raw = vec![b"hdr:", b"  HDR: payload  "];
    assert_eq!(sum_all(&items), 2);
    assert_eq!(c.formatted_with("ops"), "req=30ops");
    assert_eq!(g.formatted_with('%'), "cpu=70%");
    assert!(inspect_local_frame(raw[0]));
    assert!(matches!(inspect_local_frame(raw[1]), true));
    let _s = format!("v={}", helper_fn());
    let _c = vec![c"c_only_lit"];
    let _rep = vec![repeated_call(); 3];
}
"##;
    let parsed = ParsedSource::parse(src).expect("must parse macro-nested source");
    let main_body = parsed.fn_body("main").expect("main body");

    assert!(main_body.contains_call("sum_all"));
    assert_eq!(main_body.count_calls("formatted_with"), 2);
    assert_eq!(main_body.count_calls("inspect_local_frame"), 2);
    assert!(main_body.contains_call("helper_fn"));
    assert!(main_body.contains_call("repeated_call"));
    assert!(!main_body.contains_call("nonexistent_call"));

    assert!(parsed.has_string_literal("audit:first"));
    assert!(parsed.has_string_literal("audit:second"));
    assert!(parsed.has_string_literal("req=30ops"));
    assert!(parsed.has_string_literal("cpu=70%"));
    assert!(!parsed.has_string_literal("c_only_lit"));
    assert!(!parsed.has_string_literal("missing"));

    assert!(parsed.has_byte_string_literal(b"hdr:"));
    assert!(parsed.has_byte_string_literal(b"  HDR: payload  "));
    assert!(!parsed.has_byte_string_literal(b"other"));
}

fn test_trait_default_method_collection() {
    let src = r#"
use core::fmt::Display;
trait Metric {
    fn value(&self) -> u64;
    fn formatted_with<T: Display>(&self, unit: T) -> usize
    where
        Self: Sized,
    {
        let _ = unit;
        self.value() as usize
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("must parse trait default method");
    assert!(
        parsed.fn_body("value").is_none(),
        "bodyless trait method declaration must not be collected as FnBody"
    );
    let fmt_fn = parsed
        .fn_body("formatted_with")
        .expect("default trait method must be collected by FnCollector");
    assert!(fmt_fn.sig_contains_ident("Display"));
    assert!(fmt_fn.sig_compact().contains("Self:Sized"));
    assert!(fmt_fn.contains_call("value"));
}

fn test_use_or_path_prefix_and_item_scoped_fn_helpers() {
    for valid in [
        "use core::fmt::{self, Write};",
        "use core::fmt;",
        "use core::fmt as cfmt;",
        "use core::fmt::*;",
        "use core::{fmt::Write, ptr};",
        "fn f() -> core::fmt::Result { Ok(()) }",
        "fn f() -> ::core::fmt::Result { Ok(()) }",
    ] {
        let p = ParsedSource::parse(valid).expect("valid use/path sample");
        assert!(
            p.contains_use_or_path_prefix(&["core", "fmt"]),
            "expected contains_use_or_path_prefix(&[\"core\", \"fmt\"]) to match: {valid}"
        );
    }

    for invalid in [
        "use std::fmt::{self, Write};",
        "use my_core::fmt;",
        "// use core::fmt;\nfn f() { let _ = \"core::fmt\"; }",
    ] {
        let p = ParsedSource::parse(invalid).expect("negative sample");
        assert!(
            !p.contains_use_or_path_prefix(&["core", "fmt"]),
            "expected contains_use_or_path_prefix(&[\"core\", \"fmt\"]) to reject: {invalid}"
        );
    }

    let scoped_src = r#"
#[unsafe(no_mangle)]
#[unsafe(link_section = ".text")]
pub extern "C" fn target_export() -> u32 { 1 }

#[must_use = "reason"]
fn internal_helper() -> u32 { 2 }
"#;
    let parsed = ParsedSource::parse(scoped_src).expect("scoped helpers source");
    let target = parsed
        .unique_fn_body("scoped.rs", "target_export")
        .expect("target_export");
    assert!(target.is_pub());
    assert!(target.has_extern_abi("C"));
    assert!(!target.has_extern_abi("Rust"));
    assert!(target.has_unsafe_attr("no_mangle", None));
    assert!(target.has_unsafe_attr("link_section", Some(".text")));
    assert!(!target.has_unsafe_attr("link_section", Some(".data")));
    assert!(!target.has_attr_ident("must_use"));

    let helper = parsed
        .unique_fn_body("scoped.rs", "internal_helper")
        .expect("internal_helper");
    assert!(!helper.is_pub());
    assert!(!helper.has_extern_abi("C"));
    assert!(!helper.has_unsafe_attr("no_mangle", None));
    assert!(helper.has_attr_ident("must_use"));
    assert!(!helper.has_attr_ident("inline"));
}

fn test_lexical_safety_comment_bypasses() {
    // 1) تجاوزات مرفوضة: "// SAFETY:" داخل سلاسل نصية عادية أو خام أو بايتية أو C أو متعددة الأسطر
    let bypasses = [
        (
            "same-line string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = "// SAFETY: fake"; unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "preceding-line string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = "// SAFETY: fake";
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "multiline string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = "
// SAFETY: fake
";
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "raw multiline string literal",
            r##"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = r#"
// SAFETY: fake
"#;
    unsafe { core::ptr::read_volatile(p) }
}
"##,
        ),
        (
            "c-string literal",
            r##"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = c"// SAFETY: fake"; unsafe { core::ptr::read_volatile(p) }
}
"##,
        ),
        (
            "byte-string literal",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    let _ = b"// SAFETY: fake"; unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "blank line breaks contiguity",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    // SAFETY: stale

    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
    ];
    for (label, src) in bypasses {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_err(),
            "safety bypass `{label}` must be rejected"
        );
    }

    // 2) حالات مشروعة مقبولة
    let valid_cases = [
        (
            "block comment inline",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    /* SAFETY: valid block comment */ unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "multiline block comment above",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    /*
     * SAFETY: valid multiline block comment
     */
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "intervening attribute",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    // SAFETY: valid with attribute
    #[allow(unused_unsafe)]
    unsafe { core::ptr::read_volatile(p) }
}
"#,
        ),
        (
            "let binding with preceding safety comment",
            r#"
pub unsafe fn f(p: *const u32) -> u32 {
    // SAFETY: valid let binding
    let v = unsafe { core::ptr::read_volatile(p) };
    v
}
"#,
        ),
    ];
    for (label, src) in valid_cases {
        assert!(
            check_safety_comments_for_unsafe_blocks(src).is_ok(),
            "valid safety comment `{label}` must be accepted"
        );
    }
}

fn test_hardened_ast_primitives() {
    // 1) #[expect(...)] + #[allow(...)] مع reason
    let expect_src = r#"
#![expect(private_interfaces, reason = "bypass attempt")]
fn f() {}
"#;
    assert!(
        ParsedSource::parse(expect_src)
            .unwrap()
            .has_allow_lint("private_interfaces")
    );
    let expect_reason_first = r#"
#[expect(reason = "bypass", private_interfaces)]
fn f() {}
"#;
    assert!(
        ParsedSource::parse(expect_reason_first)
            .unwrap()
            .has_allow_lint("private_interfaces")
    );

    // 2) ExactIdentArgsCallFinder على استدعاءات الأساليب أيضًا
    let method_call_block = ParsedBlock::parse("self.fallback_scalar(a, b, out);").unwrap();
    assert!(
        method_call_block
            .as_body()
            .has_call_with_exact_ident_args("fallback_scalar", &["a", "b", "out"])
    );
    assert!(
        !method_call_block
            .as_body()
            .has_call_with_exact_ident_args("fallback_scalar", &["a", "b"])
    );

    // 3) struct_has_derive و struct_field_is_private و struct_field_type_contains_any_ident
    let structs_src = r#"
#[derive(Debug, Clone)]
struct Helper(u32);

struct OneShotNonce([u8; 12]);

pub struct Session<S> {
    user: String,
    pub(crate) leaked: u8,
    _state: core::marker::PhantomData<S>,
}

pub struct RawKey(u64);
pub struct BadKey(pub u64);

struct AppState {
    in_flight: std::sync::atomic::AtomicUsize,
}

fn decoy_str() {
    let _ = "struct FakeState { in_flight: AtomicUsize }";
}
"#;
    let ps = ParsedSource::parse(structs_src).unwrap();
    assert!(ps.struct_has_derive("Helper", "Debug"));
    assert!(ps.struct_has_derive("Helper", "Clone"));
    assert!(!ps.struct_has_derive("OneShotNonce", "Clone"));
    assert!(!ps.struct_has_derive("OneShotNonce", "Copy"));

    assert!(ps.struct_field_is_private("Session", "user"));
    assert!(ps.struct_field_is_private("Session", "_state"));
    assert!(!ps.struct_field_is_private("Session", "leaked"));
    assert!(ps.struct_field_is_private("RawKey", "0"));
    assert!(!ps.struct_field_is_private("BadKey", "0"));

    assert!(ps.struct_field_type_contains_any_ident(
        "AppState",
        "in_flight",
        &["AtomicUsize", "Mutex", "RwLock"]
    ));
    assert!(!ps.struct_field_type_contains_any_ident(
        "FakeState",
        "in_flight",
        &["AtomicUsize", "Mutex", "RwLock"]
    ));

    // 4) param_is_owned_type و has_attr_path و has_index_or_loop_or_bool_combinator
    let fn_src = r#"
#[must_use = "must inspect result"]
fn seal_owned(nonce: OneShotNonce, data: &[u8]) -> usize { data.len() }
fn seal_ref(nonce: &OneShotNonce) {}
fn seal_mut_ref(nonce: &mut OneShotNonce) {}
fn seal_lt_ref<'a>(nonce: &'a OneShotNonce) {}

fn ct_select_index(a: u8, b: u8, choice: u8) -> u8 { [b, a][(choice & 1) as usize] }
fn ct_select_bool(a: bool, b: bool) -> bool { a && b }
fn ct_select_clean(a: u8, b: u8, choice: u8) -> u8 {
    let mask = 0u8.wrapping_sub(choice & 1);
    (a & mask) | (b & !mask)
}
"#;
    let pf = ParsedSource::parse(fn_src).unwrap();
    let owned = pf.fn_body("seal_owned").unwrap();
    assert!(owned.has_attr_path("must_use"));
    assert!(owned.param_is_owned_type("OneShotNonce"));
    assert!(
        !pf.fn_body("seal_ref")
            .unwrap()
            .param_is_owned_type("OneShotNonce")
    );
    assert!(
        !pf.fn_body("seal_mut_ref")
            .unwrap()
            .param_is_owned_type("OneShotNonce")
    );
    assert!(
        !pf.fn_body("seal_lt_ref")
            .unwrap()
            .param_is_owned_type("OneShotNonce")
    );

    assert!(
        pf.fn_body("ct_select_index")
            .unwrap()
            .has_index_or_loop_or_bool_combinator()
    );
    assert!(
        pf.fn_body("ct_select_bool")
            .unwrap()
            .has_index_or_loop_or_bool_combinator()
    );
    assert!(
        !pf.fn_body("ct_select_clean")
            .unwrap()
            .has_index_or_loop_or_bool_combinator()
    );

    // 5) macro_rules_contains_tokens و has_use_path و has_unsafe_extern_block
    let macro_and_ffi_src = r#"
use super::render_metric;

macro_rules! format_metric {
    ($n:expr, $v:expr) => {{
        $crate::render_metric($n, $v)
    }};
}

macro_rules! decoy_macro {
    () => { "$crate::render_metric @munch stringify!" };
}

unsafe extern "C" {
    safe fn rl_drill02_triple_wrapping(x: i32) -> i32;
}
"#;
    let pm = ParsedSource::parse(macro_and_ffi_src).unwrap();
    assert!(
        pm.macro_rules_contains_tokens("format_metric", &["$", "crate", ":", ":", "render_metric"])
    );
    assert!(
        !pm.macro_rules_contains_tokens("decoy_macro", &["$", "crate", ":", ":", "render_metric"])
    );
    assert!(pm.has_use_path(&["super", "render_metric"]));
    assert!(!pm.has_use_path(&["crate", "render_metric"]));
    assert!(pm.has_unsafe_extern_block("C", "rl_drill02_triple_wrapping"));
    assert!(!pm.has_unsafe_extern_block("C", "other_fn"));

    // 6) has_short_circuit_on_secret_bindings في الكتل المتداخلة وتفكيك الأنماط
    let nested_block = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            if tag == mac { return false; }
        }
        "#,
    )
    .unwrap();
    assert!(nested_block.as_body().has_short_circuit_on_secret_bindings(
        &["compute_tag"],
        &["expected_digest"],
        &["ct_eq"]
    ));

    let tuple_destructure = ParsedBlock::parse(
        r#"
        let (t1, _) = (compute_tag(), 0u8);
        if t1 != mac { return false; }
        "#,
    )
    .unwrap();
    assert!(
        tuple_destructure
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            )
    );

    let struct_destructure = ParsedBlock::parse(
        r#"
        let Pair { secret: s, .. } = wrap(compute_tag());
        match ok {
            true => { if s.eq(mac) { return true; } }
            false => {}
        }
        "#,
    )
    .unwrap();
    assert!(
        struct_destructure
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            )
    );
}

fn test_struct_privacy_generic_calls_and_unsafe_extern_safe_fn() {
    // 1) struct_all_fields_private: قبول الحقول الخاصة داخل mod متداخل ورفض كل صور الرؤية المقيّدة
    let private_nested = r#"
mod auth {
    pub struct Session<S> {
        user: String,
        _state: core::marker::PhantomData<fn() -> S>,
    }
}
"#;
    let p_priv = ParsedSource::parse(private_nested).unwrap();
    assert!(p_priv.struct_all_fields_private("Session", &["user", "_state"]));
    assert!(!p_priv.struct_all_fields_private("Session", &["user", "missing"]));
    assert!(!p_priv.struct_all_fields_private("NonExistent", &["user"]));

    for bad_vis in [
        "mod auth { pub struct Session<S> { pub user: String, _state: S } }",
        "mod auth { pub struct Session<S> { pub(crate) user: String, _state: S } }",
        "mod auth { pub struct Session<S> { pub(in crate) user: String, _state: S } }",
        "mod auth { pub struct Session<S> { user: String, pub(in super) _state: S } }",
        "mod auth { pub struct Session<S> { user: String, _state: S, pub extra: u8 } }",
    ] {
        let parsed = ParsedSource::parse(bad_vis).unwrap();
        assert!(
            !parsed.struct_all_fields_private("Session", &["user", "_state"]),
            "expected struct_all_fields_private to reject: {bad_vis}"
        );
    }

    // 2) has_generic_type_usage و has_call_with_generic_type_arg: تعليق النوع + turbofish + استدعاء داخل assert_eq!
    let type_annot_src = r#"
fn main() {
    let ticket: Ticket<LocalOnly> = Ticket::new(42);
    assert_send(&ticket);
    assert_eq!(std::mem::size_of::<Ticket<LocalOnly>>(), std::mem::size_of::<u64>());
}
"#;
    let p_annot = ParsedSource::parse(type_annot_src).unwrap();
    let b_annot = p_annot.fn_body("main").unwrap();
    assert!(b_annot.has_generic_type_usage("Ticket", "LocalOnly"));
    assert!(b_annot.has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"));
    assert!(b_annot.has_call_with_generic_type_arg("size_of", "Ticket", "LocalOnly"));

    let turbofish_src = r#"
fn main() {
    let ticket = Ticket::<LocalOnly>::new(42);
    assert_send(&ticket);
    assert_eq!(size_of::<Ticket<LocalOnly>>(), 8);
}
"#;
    let p_turbo = ParsedSource::parse(turbofish_src).unwrap();
    let b_turbo = p_turbo.fn_body("main").unwrap();
    assert!(b_turbo.has_generic_type_usage("Ticket", "LocalOnly"));
    assert!(b_turbo.has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"));
    assert!(b_turbo.has_call_with_generic_type_arg("size_of", "Ticket", "LocalOnly"));

    let inline_src = r#"
fn main() {
    assert_send(&Ticket::<LocalOnly>::new(42));
    assert_eq!(core::mem::size_of::<Ticket<LocalOnly>>(), 8);
}
"#;
    let p_inline = ParsedSource::parse(inline_src).unwrap();
    let b_inline = p_inline.fn_body("main").unwrap();
    assert!(b_inline.has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"));
    assert!(b_inline.has_call_with_generic_type_arg("size_of", "Ticket", "LocalOnly"));

    let dead_local_only_bypass = r#"
struct LocalOnly(std::rc::Rc<u8>);
fn main() {
    let ticket: Ticket<()> = Ticket::new(42);
    assert_send(&ticket);
    assert_eq!(std::mem::size_of::<Ticket<()>>(), std::mem::size_of::<u64>());
}
"#;
    let p_dead = ParsedSource::parse(dead_local_only_bypass).unwrap();
    let b_dead = p_dead.fn_body("main").unwrap();
    assert!(!b_dead.has_generic_type_usage("Ticket", "LocalOnly"));
    assert!(!b_dead.has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"));
    assert!(!b_dead.has_call_with_generic_type_arg("size_of", "Ticket", "LocalOnly"));

    let split_bypass = r#"
fn main() {
    let _unused: Option<Ticket<LocalOnly>> = None;
    let ticket: Ticket<()> = Ticket::new(42);
    assert_send(&ticket);
    assert_eq!(std::mem::size_of::<Ticket<LocalOnly>>(), 8);
}
"#;
    let p_split = ParsedSource::parse(split_bypass).unwrap();
    let b_split = p_split.fn_body("main").unwrap();
    assert!(!b_split.has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"));
    assert!(b_split.has_call_with_generic_type_arg("size_of", "Ticket", "LocalOnly"));

    // 3) has_unsafe_extern_safe_fn: قبول unsafe extern "C" مع safe fn (بما فيها الرؤية والسمات) ورفض غيرها
    for valid_ffi in [
        r#"unsafe extern "C" { safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"unsafe extern "C" { pub safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"unsafe extern "C" { pub(super) safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"unsafe extern "C" { #[allow(dead_code)] safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
    ] {
        let p = ParsedSource::parse(valid_ffi).unwrap();
        assert!(
            p.has_unsafe_extern_safe_fn("C", "rl_drill02_triple_wrapping"),
            "expected has_unsafe_extern_safe_fn to accept: {valid_ffi}"
        );
    }

    for invalid_ffi in [
        r#"extern "C" { safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"unsafe extern "C" { fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"unsafe extern "C" { unsafe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"unsafe extern "system" { safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"unsafe extern "C" { #[cfg(test)] safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
        r#"#[cfg(test)] unsafe extern "C" { safe fn rl_drill02_triple_wrapping(x: i32) -> i32; }"#,
    ] {
        let p = ParsedSource::parse(invalid_ffi).unwrap();
        assert!(
            !p.has_unsafe_extern_safe_fn("C", "rl_drill02_triple_wrapping"),
            "expected has_unsafe_extern_safe_fn to reject: {invalid_ffi}"
        );
    }
}

fn test_tuple_struct_privacy_and_reference_param_helpers() {
    // 1) struct_all_fields_private على هياكل الصف (tuple structs)
    let valid_tuple = r#"
mod policy {
    pub struct NonZeroRate(u32);
}
"#;
    let p_valid = ParsedSource::parse(valid_tuple).unwrap();
    assert!(p_valid.struct_all_fields_private("NonZeroRate", &[]));
    assert!(p_valid.struct_all_fields_private("NonZeroRate", &["0"]));
    assert!(!p_valid.struct_all_fields_private("NonZeroRate", &["1"]));
    assert!(!p_valid.struct_all_fields_private("NonZeroRate", &["rate"]));

    for bad_tuple in [
        "mod policy { pub struct NonZeroRate(pub u32); }",
        "mod policy { pub struct NonZeroRate(pub(crate) u32); }",
        "mod policy { pub struct NonZeroRate(pub(super) u32); }",
        "mod policy { pub struct NonZeroRate(pub(in super) u32); }",
        "mod policy { pub struct NonZeroRate(u32, pub u32); }",
        "mod policy { pub struct NonZeroRate(); }",
        "mod policy { pub struct NonZeroRate; }",
    ] {
        let p = ParsedSource::parse(bad_tuple).unwrap();
        assert!(
            !p.struct_all_fields_private("NonZeroRate", &[]),
            "expected struct_all_fields_private(&[]) to reject: {bad_tuple}"
        );
        assert!(
            !p.struct_all_fields_private("NonZeroRate", &["0"]),
            "expected struct_all_fields_private(&[\"0\"]) to reject: {bad_tuple}"
        );
    }

    // 2) has_reference_param_to: رفض كل أشكال المراجع وقبول التمرير بالقيمة
    for ref_sig in [
        "impl AuditLog { pub fn append_entry(&mut self, _p: &WritePermit, seq: u64) {} }",
        "impl AuditLog { pub fn append_entry(&mut self, _p: &mut WritePermit, seq: u64) {} }",
        "impl AuditLog { pub fn append_entry<'a>(&mut self, _p: &'a WritePermit, seq: u64) {} }",
        "impl AuditLog { pub fn append_entry<'a>(&mut self, _p: &'a mut WritePermit, seq: u64) {} }",
        "impl AuditLog { pub fn append_entry<'a>(&mut self, _p: &(&'a mut audit::WritePermit), seq: u64) {} }",
        "impl AuditLog { pub fn append_entry(&mut self, _p: Option<&mut WritePermit>, seq: u64) {} }",
    ] {
        let p = ParsedSource::parse(ref_sig).unwrap();
        let body = p.method_body("AuditLog", "append_entry").unwrap();
        assert!(
            body.has_reference_param_to("WritePermit"),
            "expected has_reference_param_to to detect reference in: {ref_sig}"
        );
    }

    for owned_sig in [
        "impl AuditLog { pub fn append_entry(&mut self, _p: WritePermit, seq: u64) {} }",
        "impl AuditLog { pub fn append_entry(&mut self, _p: audit::WritePermit, seq: u64) {} }",
        "impl AuditLog { pub fn append_entry(&mut self, _p: (WritePermit), seq: u64) {} }",
    ] {
        let p = ParsedSource::parse(owned_sig).unwrap();
        let body = p.method_body("AuditLog", "append_entry").unwrap();
        assert!(
            !body.has_reference_param_to("WritePermit"),
            "expected has_reference_param_to to accept owned param in: {owned_sig}"
        );
        assert!(
            body.param_is_owned_type("WritePermit"),
            "expected param_is_owned_type to accept owned param in: {owned_sig}"
        );
    }
}

fn test_has_pub_sealed_unit_struct_universal() {
    for valid in [
        "pub struct Sandboxed(());",
        "mod sandbox { pub struct Sandboxed(()); }",
        r#"
mod sandbox {
    pub struct Sandboxed(());
}
#[cfg(test)]
mod tests {
    struct Sandboxed;
}
"#,
    ] {
        let parsed = ParsedSource::parse(valid).unwrap();
        assert!(
            parsed.has_pub_sealed_unit_struct("Sandboxed"),
            "expected has_pub_sealed_unit_struct to accept: {valid}"
        );
    }

    for invalid in [
        "pub struct Other(());",
        "struct Sandboxed(());",
        "pub(crate) struct Sandboxed(());",
        "pub struct Sandboxed(pub ());",
        "pub struct Sandboxed(pub(crate) ());",
        "pub struct Sandboxed(pub(super) ());",
        "pub struct Sandboxed;",
        "pub struct Sandboxed();",
        "pub struct Sandboxed(u8);",
        "pub struct Sandboxed((), ());",
        "pub struct Sandboxed { _x: () }",
        // تحايل البنية الوهمية داخل وحدة متداخلة قبل أو بعد البنية المكشوفة
        r#"
mod decoy {
    pub struct Sandboxed(());
}
pub struct Sandboxed(pub ());
"#,
        r#"
pub struct Sandboxed(pub ());
mod decoy {
    pub struct Sandboxed(());
}
"#,
        r#"
mod decoy {
    pub struct Sandboxed(());
}
pub struct Sandboxed;
"#,
        r#"
mod decoy {
    pub struct Sandboxed(());
}
pub struct Sandboxed(u8);
"#,
        r#"
mod decoy {
    pub struct Sandboxed(());
}
struct Sandboxed(());
"#,
    ] {
        let parsed = ParsedSource::parse(invalid).unwrap();
        assert!(
            !parsed.has_pub_sealed_unit_struct("Sandboxed"),
            "expected has_pub_sealed_unit_struct to reject: {invalid}"
        );
    }
}

fn test_drill_suite_rejects_empty_main_stub_with_guard_and_driver() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_empty_stub_test");
    let drills_dir: PathBuf = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    fs::write(drills_dir.join("stub_guarded.rs"), "fn main() {}\n").unwrap();
    fs::write(drills_dir.join("stub_driver.rs"), "fn main() {}\n").unwrap();

    // 1) رفض القالب الفارغ `fn main() {}` عبر `with_source_guard`
    let guarded_suite = DrillSuite::new("empty_stub_guard", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("stub_guarded.rs")
        .with_source_guard(|file, raw| {
            let parsed = ParsedSource::parse(raw)?;
            if file == "stub_guarded.rs" && !parsed.contains_ident("RequiredContract") {
                return Err("missing RequiredContract".to_string());
            }
            Ok(())
        });
    let guarded_failures = guarded_suite.run_collecting_errors();
    assert_eq!(
        guarded_failures.len(),
        1,
        "DrillSuite with with_source_guard must reject empty fn main() {{}} stub"
    );
    assert!(guarded_failures[0].contains("missing RequiredContract"));

    // 2) رفض القالب الفارغ `fn main() {}` عبر `add_lib_with_driver`
    let driver_suite = DrillSuite::new("empty_stub_driver", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "stub_driver.rs",
            "stub_driver_crate",
            true,
            "fn main() { assert_eq!(stub_driver_crate::required_fn(), 42); }\n",
        );
    let driver_failures = driver_suite.run_collecting_errors();
    assert_eq!(
        driver_failures.len(),
        1,
        "DrillSuite with add_lib_with_driver must reject empty fn main() {{}} stub"
    );
}

fn test_has_type_param_bounds_order_independent() {
    for valid in [
        "fn f<E: std::error::Error + Send + Sync + 'static>(_: &E) {}",
        "fn f<E: 'static + std::error::Error + Send + Sync>(_: &E) {}",
        "fn f<E: Error + Sync + Send + 'static>(_: &E) {}",
        "fn f<E>(_: &E) where E: Sync + 'static + std::error::Error + Send {}",
        "fn f<E: Send + Error>(_: &E) where E: 'static + Sync {}",
        "fn f(_: &(impl 'static + Sync + Error + Send)) {}",
    ] {
        let p = ParsedSource::parse(valid).unwrap();
        let body = p.fn_body("f").unwrap();
        assert!(
            body.has_type_param_bounds(&["Error", "Send", "Sync"], true),
            "expected has_type_param_bounds to accept: {valid}"
        );
    }

    for invalid in [
        "fn f<E: Error + Send + Sync>(_: &E) {}",
        "fn f<E: Error + Send + 'static>(_: &E) {}",
        "fn f<E: Send + Sync + 'static>(_: &E) {}",
        "fn f<E: Send, F: Sync + 'static + Error>(_: &E, _: &F) {}",
    ] {
        let p = ParsedSource::parse(invalid).unwrap();
        let body = p.fn_body("f").unwrap();
        assert!(
            !body.has_type_param_bounds(&["Error", "Send", "Sync"], true),
            "expected has_type_param_bounds to reject: {invalid}"
        );
    }
}

fn test_nested_secret_shadowing_and_early_return_rollback() {
    // 1) تظليل متغيّر سري بمتغيّر غير سري داخل كتلة متداخلة مع مقارنة آمنة خارجها
    let safe_shadow = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            if tag == 0 {
                return false;
            }
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !safe_shadow.as_body().has_short_circuit_on_secret_bindings(
            &["compute_tag"],
            &["expected_digest"],
            &["ct_eq"]
        ),
        "shadowed non-secret local in inner block must not trigger false positive"
    );

    // 2) استعادة وسم السرية تلقائيًا بعد خروج الكتلة المتداخلة (RAII ScopeGuard rollback)
    let restored_after_block = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            let _ = tag == 0;
        }
        if tag == mac {
            return false;
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        restored_after_block
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "outer secret binding must be restored after inner shadowing block exits"
    );

    // 3) تظليل متداخل على مستويين (سري -> غير سري -> سري -> عودة لغير سري -> عودة لسري)
    let double_nested_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            {
                let tag = compute_tag();
                let _ = ct_eq(tag, mac);
            }
            if tag == 0 {
                return false;
            }
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !double_nested_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "double-nested secret binding must roll back to intermediate non-secret shadow"
    );

    let double_nested_unsafe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        {
            let tag = 0u8;
            {
                let tag = compute_tag();
                if tag == mac {
                    return false;
                }
            }
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        double_nested_unsafe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "re-binding secret inside double-nested block must still be caught"
    );

    // 4) التراجع المبكر في فرع `let ... else { return ...; }` دون تسريب التظليل
    let let_else_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        let Some(_v) = opt else {
            let tag = 0u8;
            if tag == 0 {
                return false;
            }
            return false;
        };
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !let_else_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "shadowing inside let-else diverge branch must not false-positive"
    );

    let let_else_restored = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        let Some(_v) = opt else {
            let tag = 0u8;
            return false;
        };
        if tag == mac {
            return false;
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        let_else_restored
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "let-else diverge branch must roll back shadow before subsequent statements"
    );

    // 5) عزل نطاقات if/else و match و closure
    let if_else_isolated = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        if flag {
            let tag = 0u8;
            let _ = tag == 0;
        } else {
            if tag == mac {
                return false;
            }
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        if_else_isolated
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "shadow in then-branch must not leak into else-branch"
    );

    let closure_shadow_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        let check = |tag: u8| tag == 0;
        let _ = check(1);
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !closure_shadow_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_tag"],
                &["expected_digest"],
                &["ct_eq"]
            ),
        "closure parameter shadowing outer secret must not trigger false positive"
    );

    // 6) عزل نطاقات GenericCallFinder::bound_locals عبر ScopeStack
    let generic_shadow_src = r#"
fn shadowed_only() {
    let ticket: Ticket<LocalOnly> = Ticket::new(1);
    {
        let ticket = 0u8;
        assert_send(&ticket);
    }
}

fn restored_after_shadow() {
    let ticket: Ticket<LocalOnly> = Ticket::new(1);
    {
        let ticket = 0u8;
        let _ = ticket;
    }
    assert_send(&ticket);
}

fn inner_does_not_leak() {
    {
        let ticket: Ticket<LocalOnly> = Ticket::new(1);
        let _ = ticket;
    }
    let ticket = 0u8;
    assert_send(&ticket);
}
"#;
    let pg = ParsedSource::parse(generic_shadow_src).unwrap();
    assert!(
        !pg.fn_body("shadowed_only")
            .unwrap()
            .has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"),
        "shadowed non-generic local inside inner block must not match GenericCallFinder"
    );
    assert!(
        pg.fn_body("restored_after_shadow")
            .unwrap()
            .has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"),
        "outer generic local must be restored after inner shadowing block exits"
    );
    assert!(
        !pg.fn_body("inner_does_not_leak")
            .unwrap()
            .has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"),
        "inner generic binding must not leak into outer scope"
    );
}

fn test_macro_body_scanning_across_all_visitors() {
    // 1) CallCounter: قائمة تعابير + جمل كتلة + مقاطع/TokenTree مع استبعاد تعريف `fn`
    let calls_src = r#"
fn scan_calls() {
    assert_eq!(target_fn(), 1);
    block_macro! {
        let v = target_fn();
        let _ = v;
    }
    dsl_macro!(rule => target_fn(); fn target_fn() {} other => helper(target_fn()));
}
"#;
    let pc = ParsedSource::parse(calls_src).unwrap();
    let bc = pc.fn_body("scan_calls").unwrap();
    assert_eq!(
        bc.count_calls("target_fn"),
        4,
        "CallCounter must count expr-list, stmt-block, and token-tree calls while ignoring `fn target_fn()`"
    );

    // 2) GenericTypeUsageFinder و GenericCallFinder داخل ماكرو تعابير وجمل مع عزل النطاق
    let generic_macro_src = r#"
fn in_stmt_macro() {
    block_macro! {
        let t: Ticket<LocalOnly> = Ticket::new(7);
        assert_send(&t);
    }
}

fn macro_binding_does_not_leak() {
    block_macro! {
        let t: Ticket<LocalOnly> = Ticket::new(7);
    }
    let t = 0u8;
    assert_send(&t);
}
"#;
    let pgm = ParsedSource::parse(generic_macro_src).unwrap();
    let in_stmt = pgm.fn_body("in_stmt_macro").unwrap();
    assert!(in_stmt.has_generic_type_usage("Ticket", "LocalOnly"));
    assert!(in_stmt.has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"));

    let no_leak = pgm.fn_body("macro_binding_does_not_leak").unwrap();
    assert!(no_leak.has_generic_type_usage("Ticket", "LocalOnly"));
    assert!(
        !no_leak.has_call_with_generic_type_arg("assert_send", "Ticket", "LocalOnly"),
        "generic local bound inside macro body must not leak to outer scope"
    );

    // 3) taint analysis داخل Stmt::Macro (تعابير وجمل) و Expr::Macro مع احترام التظليل
    let taint_expr_macro = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        assert!(tag == mac);
        "#,
    )
    .unwrap();
    assert!(
        taint_expr_macro
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );

    let taint_tail_expr_macro = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        dbg!(tag == mac)
        "#,
    )
    .unwrap();
    assert!(
        taint_tail_expr_macro
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );

    let taint_stmt_macro = ParsedBlock::parse(
        r#"
        block_macro! {
            let local_tag = compute_tag();
            if local_tag == mac {
                return false;
            }
        }
        "#,
    )
    .unwrap();
    assert!(
        taint_stmt_macro
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );

    let taint_macro_shadow_safe = ParsedBlock::parse(
        r#"
        let tag = compute_tag();
        block_macro! {
            let tag = 0u8;
            assert!(tag == 0);
        }
        ct_eq(tag, mac)
        "#,
    )
    .unwrap();
    assert!(
        !taint_macro_shadow_safe
            .as_body()
            .has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"])
    );
}

fn test_blanket_lint_guard_and_scoped_unsafe_calls() {
    // 1) has_allow_lint مع allow/expect/cfg_attr المتداخلة وعدم الخلط مع السمات الضيّقة أو reason
    let cfg_attr_samples = [
        ("#![allow(warnings)]\nfn main() {}", "warnings"),
        (
            "#![expect(warnings, reason = \"bypass\")]\nfn main() {}",
            "warnings",
        ),
        (
            "#![allow(rust_2024_compatibility)]\nfn main() {}",
            "rust_2024_compatibility",
        ),
        (
            "#![allow(future_incompatible)]\nfn main() {}",
            "future_incompatible",
        ),
        (
            "#[cfg_attr(all(), allow(warnings))]\nfn main() {}",
            "warnings",
        ),
        (
            "#[cfg_attr(all(), expect(warnings, reason = \"bypass\"))]\nfn main() {}",
            "warnings",
        ),
        (
            "#[cfg_attr(all(), cfg_attr(not(test), allow(unsafe_op_in_unsafe_fn)))]\nunsafe fn f() {}",
            "unsafe_op_in_unsafe_fn",
        ),
        (
            "#[cfg_attr(all(), inline, allow(warnings))]\nfn main() {}",
            "warnings",
        ),
    ];
    for (src, lint) in cfg_attr_samples {
        let parsed = ParsedSource::parse(src).expect("valid lint attr sample");
        assert!(
            parsed.has_allow_lint(lint),
            "has_allow_lint({lint}) must detect: {src}"
        );
    }

    let narrow_and_reason = r#"
#[expect(dead_code, reason = "warnings should not match inside reason string")]
struct TeachingHelper {
    unused: u8,
}
fn main() {}
"#;
    let parsed_narrow = ParsedSource::parse(narrow_and_reason).unwrap();
    assert!(parsed_narrow.has_allow_lint("dead_code"));
    assert!(!parsed_narrow.has_allow_lint("warnings"));
    assert!(!parsed_narrow.has_allow_lint("rust_2024_compatibility"));
    assert!(!parsed_narrow.has_allow_lint("unsafe_op_in_unsafe_fn"));

    // 2) FnBody::contains_call_in_unsafe_block
    let scoped_unsafe_src = r#"
unsafe fn empty_unsafe_then_bare(ptr: *const u16) -> u16 {
    unsafe {}
    ptr.read()
}

unsafe fn valid_method_in_unsafe(ptr: *const u16) -> u16 {
    unsafe { ptr.read() }
}

unsafe fn valid_path_in_unsafe(ptr: *const u16) -> u16 {
    unsafe { core::ptr::read(ptr) }
}

unsafe fn macro_inside_unsafe(ptr: *const u16) -> u16 {
    unsafe {
        let v = dbg!(ptr.read());
        v
    }
}

unsafe fn unsafe_inside_macro(ptr: *const u16) {
    assert_eq!(unsafe { ptr.read() }, 8);
}

unsafe fn bare_call_inside_macro(ptr: *const u16) {
    assert_eq!(ptr.read(), 8);
}

unsafe fn closure_resets_unsafe_scope(ptr: *const u16) {
    unsafe {
        let _f = || ptr.read();
    }
}

unsafe fn nested_fn_resets_unsafe_scope(ptr: *const u16) {
    unsafe {
        fn inner(p: *const u16) -> u16 {
            p.read()
        }
        let _ = (ptr, inner as fn(*const u16) -> u16);
    }
}
"#;
    let ps_unsafe = ParsedSource::parse(scoped_unsafe_src).unwrap();
    assert!(
        !ps_unsafe
            .fn_body("empty_unsafe_then_bare")
            .unwrap()
            .contains_call_in_unsafe_block("read"),
        "empty unsafe {{}} followed by bare ptr.read() must be rejected"
    );
    assert!(
        ps_unsafe
            .fn_body("valid_method_in_unsafe")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        ps_unsafe
            .fn_body("valid_path_in_unsafe")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        ps_unsafe
            .fn_body("macro_inside_unsafe")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        ps_unsafe
            .fn_body("unsafe_inside_macro")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        !ps_unsafe
            .fn_body("bare_call_inside_macro")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        !ps_unsafe
            .fn_body("closure_resets_unsafe_scope")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );
    assert!(
        !ps_unsafe
            .fn_body("nested_fn_resets_unsafe_scope")
            .unwrap()
            .contains_call_in_unsafe_block("read")
    );

    // 3) DrillSuite: الحارس المركزي قبل source_guard وقبل rustc + أعلام -F + قبول #[expect(dead_code)]
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_lint_guard");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    for (file_name, src) in [
        (
            "allow_warnings.rs",
            "#![allow(warnings)]\nfn main() { let x = 1; }\n",
        ),
        (
            "expect_warnings.rs",
            "#![expect(warnings, reason = \"hide\")]\nfn main() { let x = 1; }\n",
        ),
        (
            "allow_rust2024.rs",
            "#![allow(rust_2024_compatibility)]\nfn main() {}\n",
        ),
        (
            "cfg_attr_allow_warnings.rs",
            "#[cfg_attr(all(), allow(warnings))]\nfn main() { let x = 1; }\n",
        ),
    ] {
        fs::write(drills_dir.join(file_name), src).unwrap();
        let guard_reached = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let guard_reached_clone = std::sync::Arc::clone(&guard_reached);

        let failures = DrillSuite::new("lint_guard_test", scratch.path())
            .with_drills_dir(&drills_dir)
            .add_binary(file_name)
            .with_source_guard(move |_, _| {
                guard_reached_clone.store(true, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .run_collecting_errors();

        assert_eq!(
            failures.len(),
            1,
            "DrillSuite must reject blanket lint suppression in `{file_name}`"
        );
        assert!(
            failures[0].contains("انتهاك حارس التحذيرات الشامل"),
            "expected Arabic centralized guard message for `{file_name}`, got: {}",
            failures[0]
        );
        assert!(
            !guard_reached.load(std::sync::atomic::Ordering::SeqCst),
            "centralized blanket lint guard must run BEFORE per-crate source_guard for `{file_name}`"
        );
    }

    // طبقة فحص AST داخل `macro_rules!`: حتى لو حقن ماكرو `#[allow(unsafe_op_in_unsafe_fn)]`
    // يكتشفه حارس التحذيرات الشامل قبل استدعاء rustc (وتبقى `-F unsafe_op_in_unsafe_fn` خط دفاع ثانٍ).
    let macro_bypass_src = r#"
macro_rules! hide_lint {
    ($item:item) => {
        #[allow(unsafe_op_in_unsafe_fn)]
        $item
    };
}

hide_lint! {
    unsafe fn raw_read(p: *const u8) -> u8 {
        p.read()
    }
}

fn main() {
    let v = 7u8;
    assert_eq!(unsafe { raw_read(&raw const v) }, 7);
}
"#;
    fs::write(drills_dir.join("macro_bypass.rs"), macro_bypass_src).unwrap();
    let macro_failures = DrillSuite::new("lint_forbid_layer", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("macro_bypass.rs")
        .run_collecting_errors();
    assert_eq!(
        macro_failures.len(),
        1,
        "centralized AST guard must reject macro-emitted allow(unsafe_op_in_unsafe_fn)"
    );
    assert!(
        macro_failures[0].contains("انتهاك حارس التحذيرات الشامل"),
        "expected centralized AST guard failure for macro-emitted allow(unsafe_op_in_unsafe_fn), got: {}",
        macro_failures[0]
    );

    // طبقة المترجم (-F warnings -F forbidden_lint_groups): ترفض rustc أي محاولة لكتم التحذيرات حتى عبر `#[expect(dead_code, ...)]`
    let narrow_forbid_src = r#"
#[expect(dead_code, reason = "حقل تعليمي لتوضيح التخطيط")]
struct TeachingMarker {
    id: u64,
}

fn main() {
    let _m = TeachingMarker { id: 1 };
}
"#;
    fs::write(drills_dir.join("narrow_expect.rs"), narrow_forbid_src).unwrap();
    let narrow_failures = DrillSuite::new("narrow_expect_forbid", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("narrow_expect.rs")
        .run_collecting_errors();
    assert_eq!(
        narrow_failures.len(),
        1,
        "-F warnings -F forbidden_lint_groups must reject #[expect(dead_code, ...)] at compiler level: {narrow_failures:?}"
    );
    assert!(
        narrow_failures[0].contains("فشل الترجمة"),
        "expected compiler failure from -F warnings -F forbidden_lint_groups, got: {}",
        narrow_failures[0]
    );

    // قبول تدريب Rust 2024 سليم بـ #[repr(C)] وكتلة unsafe { ptr.read() } موثّقة بـ // SAFETY:
    let documented_unsafe_ok = r#"
#[repr(C)]
struct Header {
    version: u8,
    align: u16,
}

unsafe fn read_align(ptr: *const Header) -> Option<u16> {
    if ptr.is_null() || !ptr.is_aligned() {
        return None;
    }
    // SAFETY: المؤشر غير صفري ومُحاذى ويشير إلى قيمة مهيّأة.
    let hdr = unsafe { ptr.read() };
    Some(hdr.align)
}

fn main() {
    let hdr = Header { version: 1, align: 8 };
    assert_eq!(hdr.version, 1);
    // SAFETY: `&raw const hdr` مؤشر صالح ومُحاذى.
    assert_eq!(unsafe { read_align(&raw const hdr) }, Some(8));
}
"#;
    fs::write(
        drills_dir.join("documented_unsafe.rs"),
        documented_unsafe_ok,
    )
    .unwrap();
    let doc_ok_failures = DrillSuite::new("doc_unsafe_ok", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("documented_unsafe.rs")
        .with_source_guard(|_, raw| {
            let parsed = ParsedSource::parse(raw)?;
            let body = parsed.unique_fn_body("documented_unsafe.rs", "read_align")?;
            if !body.contains_call_in_unsafe_block("read") {
                return Err("missing read inside unsafe block".to_string());
            }
            check_safety_comments_for_unsafe_blocks(raw)
        })
        .run_collecting_errors();
    assert!(
        doc_ok_failures.is_empty(),
        "valid #[repr(C)] + documented unsafe {{ ptr.read() }} must pass: {doc_ok_failures:?}"
    );
}

fn test_unified_ct_taint_analysis_and_branchless_select() {
    // 1) تتبّع الأسماء البديلة وتفكيك الأنماط عبر المحلّل الموحّد `has_short_circuit_on_params`
    let alias_bypasses = [
        (
            "direct local alias chain",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let x = a; let y = b; x == y }",
        ),
        (
            "multi-hop alias chain",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let x = a; let y = x; let z = y; z != b }",
        ),
        (
            "tuple destructure alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let (x, y) = (a, b); x == y }",
        ),
        (
            "slice pattern alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let [first, ..] = a else { return false }; first == &b[0] }",
        ),
        (
            "reference pattern alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let &x = &a; x == b }",
        ),
        (
            "struct pattern alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { let Pair { inner: x } = Pair { inner: a }; x == b }",
        ),
        (
            "Rust 2024 if-let chain alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { if let Some(x) = Some(a) && x == b { return true; } false }",
        ),
        (
            "return block alias",
            "fn ct_eq(a: &[u8], b: &[u8]) -> bool { return { let x = a; x == b }; }",
        ),
    ];
    for (label, src) in alias_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid alias bypass snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "alias bypass `{label}` must be caught by unified taint analyzer"
        );
    }

    // 2) Expr::Assign: تلويث متغيّر مسبق الإعلان وتطهيره عند الإسناد لقيمة غير سرّية مع حفظ النطاقات
    let assign_tainted = ParsedBlock::parse(
        r#"
        let mut expected_mac = [0u8; 32];
        expected_mac = compute_educational_gateway_tag(key, &transcript);
        if expected_mac != mac {
            return false;
        }
        "#,
    )
    .unwrap();
    assert!(
        assign_tainted
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "Expr::Assign with secret RHS must taint pre-declared mutable local"
    );

    let assign_in_branch_propagates = ParsedBlock::parse(
        r#"
        let mut expected_mac = [0u8; 32];
        if flag {
            expected_mac = compute_educational_gateway_tag(key, &transcript);
        }
        if expected_mac == mac {
            return true;
        }
        "#,
    )
    .unwrap();
    assert!(
        assign_in_branch_propagates
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "Expr::Assign inside if-branch mutating outer local must propagate taint out of branch"
    );

    let assign_indexed_taints_buf = ParsedSource::parse(
        r#"
        fn copy_and_eq(a: &[u8; 4], b: &[u8; 4]) -> bool {
            let mut buf = [0u8; 4];
            for i in 0..4 {
                buf[i] = a[i];
            }
            buf == *b
        }
        "#,
    )
    .unwrap();
    assert!(
        assign_indexed_taints_buf
            .fn_body("copy_and_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "indexed assignment buf[i] = a[i] must taint buf"
    );

    let assign_cleared_same_scope = ParsedBlock::parse(
        r#"
        let mut tag = compute_educational_gateway_tag(key, &transcript);
        let ok = ct_eq(&tag, mac);
        tag = [0u8; 32];
        if tag == [0u8; 32] {
            return ok;
        }
        false
        "#,
    )
    .unwrap();
    assert!(
        !assign_cleared_same_scope
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "Expr::Assign with non-secret RHS in same scope must clear taint"
    );

    let assign_cleared_only_in_branch_keeps_outer_taint = ParsedBlock::parse(
        r#"
        let mut tag = compute_educational_gateway_tag(key, &transcript);
        if flag {
            tag = [0u8; 32];
            if tag == [0u8; 32] {}
        }
        if tag == mac {
            return false;
        }
        true
        "#,
    )
    .unwrap();
    assert!(
        assign_cleared_only_in_branch_keeps_outer_taint
            .as_body()
            .has_short_circuit_on_secret_bindings(
                &["compute_educational_gateway_tag"],
                &[],
                &["ct_eq"]
            ),
        "clearing outer local inside conditional branch must not clear taint after branch"
    );

    // 3) جميع أساليب المقارنة والمكررات قصيرة الدائرة وصيغ الاستدعاء المؤهّل و UFCS
    let method_bypasses = [
        ("method .eq", "a.eq(b)"),
        ("method .ne", "a.ne(b)"),
        ("method .cmp", "a.cmp(b).is_eq()"),
        ("method .partial_cmp", "a.partial_cmp(b).is_some()"),
        ("method .all", "a.iter().zip(b).all(|(x, y)| x == y)"),
        ("method .any", "a.iter().zip(b).any(|(x, y)| x != y)"),
        (
            "method .try_for_each",
            "a.iter().zip(b).try_for_each(|(x, y)| if x == y { Ok(()) } else { Err(()) }).is_ok()",
        ),
        (
            "method .try_fold",
            "a.iter().zip(b).try_fold((), |_, (x, y)| if x == y { Some(()) } else { None }).is_some()",
        ),
        (
            "method .find",
            "a.iter().zip(b).find(|(x, y)| x != y).is_none()",
        ),
        (
            "method .position",
            "a.iter().zip(b).position(|(x, y)| x != y).is_none()",
        ),
        ("PartialEq::eq", "PartialEq::eq(a, b)"),
        ("PartialEq::ne", "PartialEq::ne(a, b)"),
        ("Ord::cmp", "Ord::cmp(a, b).is_eq()"),
        (
            "PartialOrd::partial_cmp",
            "PartialOrd::partial_cmp(a, b).is_some()",
        ),
        (
            "UFCS PartialEq::ne",
            "<[u8] as core::cmp::PartialEq>::ne(a, b)",
        ),
        (
            "UFCS Ord::cmp",
            "<[u8] as core::cmp::Ord>::cmp(a, b).is_eq()",
        ),
        (
            "UFCS PartialOrd::partial_cmp",
            "<[u8] as core::cmp::PartialOrd>::partial_cmp(a, b).is_some()",
        ),
        ("direct UFCS <[u8]>::eq", "<[u8]>::eq(a, b)"),
    ];
    for (label, expr) in method_bypasses {
        let src = format!("fn check(a: &[u8], b: &[u8]) -> bool {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid short-circuit method sample");
        let body = parsed.fn_body("check").expect("check body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "short-circuit method/UFCS `{label}` must be rejected by unified taint analyzer"
        );
        assert!(
            body.has_short_circuit_method_on_ident("a", false),
            "short-circuit method/UFCS `{label}` must also be rejected by has_short_circuit_method_on_ident"
        );
    }

    // 4) السماح بمقارنات `.len()` وحلقات الفهرس `0..a.len()` على المخازن الملوّثة
    let len_allowed = ParsedSource::parse(
        r#"
        fn valid_ct_eq(a: &[u8], b: &[u8]) -> bool {
            let n = a.len();
            if n != b.len() || a.len().cmp(&b.len()).is_ne() {
                return false;
            }
            let mut diff = 0u8;
            for i in 0..a.len() {
                if i == usize::MAX {
                    return false;
                }
                diff |= a[i] ^ b[i];
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    assert!(
        !len_allowed
            .fn_body("valid_ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        ".len() comparisons and 0..a.len() loop indices must not trigger false positives"
    );

    // 5) كشف تجاوزات ct_select عبر bool::then/then_some وأساليب الفهرسة والتقطيع
    let select_bypasses = [
        (
            "method .then_some",
            "(choice & 1 == 1).then_some(a).unwrap_or(b)",
        ),
        ("method .then", "(choice & 1 == 1).then(|| a).unwrap_or(b)"),
        (
            "bool::then_some",
            "bool::then_some(choice & 1 == 1, a).unwrap_or(b)",
        ),
        (
            "bool::then",
            "bool::then(choice & 1 == 1, || a).unwrap_or(b)",
        ),
        ("slice .get", "*[b, a].get((choice & 1) as usize).unwrap()"),
        (
            "slice .get_unchecked",
            "*[b, a].get_unchecked((choice & 1) as usize)",
        ),
        ("slice .first", "*[b, a].first().unwrap()"),
        ("slice .last", "*[b, a].last().unwrap()"),
        (
            "slice .split_at",
            "let (_, r) = [b, a].split_at((choice & 1) as usize); r[0]",
        ),
        (
            "UFCS <[u8]>::get",
            "*<[u8]>::get(&[b, a], (choice & 1) as usize).unwrap()",
        ),
    ];
    for (label, expr) in select_bypasses {
        let src = format!("fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid ct_select bypass sample");
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            body.has_index_or_loop_or_bool_combinator(),
            "ct_select bypass `{label}` must be rejected by has_index_or_loop_or_bool_combinator"
        );
    }

    let select_clean = ParsedSource::parse(
        r#"
        fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let mask = 0u8.wrapping_sub(std::hint::black_box(choice & 1));
            (a & mask) | (b & !mask)
        }
        "#,
    )
    .unwrap();
    let select_clean_body = select_clean.fn_body("ct_select").unwrap();
    assert!(
        !select_clean_body.has_branch()
            && !select_clean_body.has_index_or_loop_or_bool_combinator(),
        "valid bitwise mask ct_select with black_box must pass"
    );
}

fn test_l1_l3_structural_ast_helpers() {
    // 1) struct_has_borrowed_fields_with_lifetime: إيجابي وسلبي وحماية من الخداع
    for valid in [
        "struct HeaderView<'a> { key: &'a str, value: &'a str }",
        "struct HeaderView<'hdr> { key: &'hdr str, value: &'hdr str }",
        "struct HeaderView<'k, 'v> { key: &'k str, value: &'v str }",
        "struct HeaderView<'a> { key: &'a std::primitive::str, value: &'a str }",
    ] {
        let p = ParsedSource::parse(valid).unwrap();
        assert!(
            p.struct_has_borrowed_fields_with_lifetime("HeaderView", &["key", "value"], "str"),
            "valid borrowed HeaderView must pass: {valid}"
        );
    }

    for invalid in [
        "struct HeaderView { key: String, value: String }",
        "struct HeaderView<'a> { key: String, value: &'a str }",
        "struct HeaderView<'a> { key: &'static str, value: &'a str }",
        "struct HeaderView { key: &str, value: &str }",
        "struct HeaderView<'a> { key: &'a str }",
        "mod decoy { struct HeaderView { key: String, value: String } } struct HeaderView<'a> { key: &'a str, value: &'a str }",
        "#[cfg(test)] struct HeaderView<'a> { key: &'a str, value: &'a str }",
        "// struct HeaderView<'a> { key: &'a str, value: &'a str }\nfn f() { let _ = \"HeaderView\"; }",
    ] {
        let p = ParsedSource::parse(invalid).unwrap();
        assert!(
            !p.struct_has_borrowed_fields_with_lifetime("HeaderView", &["key", "value"], "str"),
            "invalid HeaderView must be rejected: {invalid}"
        );
    }

    // 2) struct_has_field_referencing_ident: حقول مسماة وصفية ورفض الوحدات المفرغة والـ decoy
    for (src, struct_name, ident) in [
        (
            "pub struct LocalOnly(pub std::rc::Rc<u8>);",
            "LocalOnly",
            "Rc",
        ),
        ("pub struct LocalOnly { inner: Rc<u8> }", "LocalOnly", "Rc"),
        (
            "pub struct Ticket<S> { id: u64, _m: PhantomData<fn() -> S> }",
            "Ticket",
            "PhantomData",
        ),
        (
            "pub struct Ticket<S>(u64, core::marker::PhantomData<fn() -> S>);",
            "Ticket",
            "PhantomData",
        ),
    ] {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            p.struct_has_field_referencing_ident(struct_name, ident),
            "valid struct `{struct_name}` referencing `{ident}` must pass: {src}"
        );
    }

    for (src, struct_name, ident) in [
        (
            "pub struct LocalOnly; fn unused() { let _ = Rc::new(0u8); }",
            "LocalOnly",
            "Rc",
        ),
        ("pub struct LocalOnly { rc: u8 }", "LocalOnly", "Rc"),
        (
            "mod decoy { pub struct LocalOnly; } pub struct LocalOnly(pub Rc<u8>);",
            "LocalOnly",
            "Rc",
        ),
        (
            "#[cfg(test)] pub struct LocalOnly(pub Rc<u8>);",
            "LocalOnly",
            "Rc",
        ),
        (
            "pub struct Ticket<S> { id: u64 } fn unused() { let _ = PhantomData::<u8>; }",
            "Ticket",
            "PhantomData",
        ),
    ] {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            !p.struct_has_field_referencing_ident(struct_name, ident),
            "invalid struct `{struct_name}` referencing `{ident}` must be rejected: {src}"
        );
    }

    // 3) macro_rules_arm_precedes_catchall: ترتيب أذرع @munch قبل الذراع الشاملة ووجود stringify!
    let valid_macro = r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; ) => {};
            ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
                $out.push((stringify!($job), 0));
                cron_tasks!(@munch $out; $($rest)*);
            };
            ( $($tokens:tt)* ) => {{
                let mut schedule = Vec::new();
                cron_tasks!(@munch schedule; $($tokens)*);
                schedule
            }};
        }
    "#;
    let p_valid_mac = ParsedSource::parse(valid_macro).unwrap();
    assert!(p_valid_mac.macro_rules_arm_precedes_catchall(
        "cron_tasks",
        &["@", "munch"],
        &["stringify", "!"],
    ));

    let invalid_macros = [
        // الذراع الشاملة تسبق @munch
        r#"
        macro_rules! cron_tasks {
            ( $($tokens:tt)* ) => {{ vec![("bootstrap", 0)] }};
            ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
                $out.push((stringify!($job), 0));
            };
        }
        "#,
        // ذراع @munch واحدة قبل الشاملة وأخرى بعدها
        r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; ) => {};
            ( $($tokens:tt)* ) => {{ vec![] }};
            ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
                $out.push((stringify!($job), 0));
            };
        }
        "#,
        // stringify! في الذراع الشاملة فقط وليس داخل ذراع @munch
        r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; ) => {};
            ( $($tokens:tt)* ) => {{
                let _ = stringify!(bootstrap);
                vec![]
            }};
        }
        "#,
        // بدون ذراع شاملة أصلًا
        r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; once $job:ident; ) => { $out.push((stringify!($job), 0)); };
        }
        "#,
    ];
    for sample in invalid_macros {
        let p = ParsedSource::parse(sample).unwrap();
        assert!(
            !p.macro_rules_arm_precedes_catchall(
                "cron_tasks",
                &["@", "munch"],
                &["stringify", "!"]
            ),
            "invalid macro_rules! arm ordering must be rejected: {sample}"
        );
    }

    // 4) has_local_newtype_trait_impl: بنية صفية أو مسماة تغلّف BTreeSet وتقرأ self داخل fn fmt
    for valid_newtype in [
        r#"
        struct TagList(BTreeSet<&'static str>);
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for tag in &self.0 { write!(f, "{tag}")?; }
                Ok(())
            }
        }
        "#,
        r#"
        struct TagList<'a> { tags: std::collections::BTreeSet<&'a str> }
        impl std::fmt::Display for TagList<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.tags.len())
            }
        }
        "#,
    ] {
        let p = ParsedSource::parse(valid_newtype).unwrap();
        assert!(
            p.has_local_newtype_trait_impl("Display", "BTreeSet", "fmt"),
            "valid local newtype Display impl must pass: {valid_newtype}"
        );
    }

    for invalid_newtype in [
        // بنية وحدة فارغة مع نص ثابت
        r#"
        struct TagList;
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let _ = BTreeSet::from(["a"]);
                write!(f, "alpha | beta | gamma")
            }
        }
        "#,
        // تغلّف BTreeSet لكن fn fmt تتجاهل self (وتذكر "self" في سلسلة نصية فقط)
        r#"
        struct TagList(BTreeSet<&'static str>);
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let _ = "self";
                write!(f, "alpha | beta | gamma")
            }
        }
        "#,
        // تطبيق مباشر على النوع الأجنبي BTreeSet
        r#"
        impl fmt::Display for BTreeSet<&'static str> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for tag in self.iter() { write!(f, "{tag}")?; }
                Ok(())
            }
        }
        "#,
        // decoy struct فارغ داخل وحدة متداخلة
        r#"
        mod decoy { struct TagList; }
        struct TagList(BTreeSet<&'static str>);
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0.len())
            }
        }
        "#,
    ] {
        let p = ParsedSource::parse(invalid_newtype).unwrap();
        assert!(
            !p.has_local_newtype_trait_impl("Display", "BTreeSet", "fmt"),
            "invalid newtype Display impl must be rejected: {invalid_newtype}"
        );
    }

    // 5) has_shared_slice_borrow_in_assert_eq: استعارة شريحة مشتركة وربطها بـ assert_eq!
    for valid_body in [
        r#"fn main() { let prefix = &r[..4]; assert_eq!(prefix, "auth"); }"#,
        r#"fn main() { let p: &str = &log[0..4]; assert_eq!("auth", p); }"#,
        r#"fn main() { { let prefix = &(*r)[..4]; std::assert_eq!(prefix, "auth"); } }"#,
    ] {
        let p = ParsedSource::parse(valid_body).unwrap();
        let body = p.fn_body("main").unwrap();
        assert!(
            body.has_shared_slice_borrow_in_assert_eq(&["r", "log"]),
            "valid shared slice borrow in assert_eq! must pass: {valid_body}"
        );
    }

    for invalid_body in [
        // بدون استعارة شريحة
        r#"fn main() { assert_eq!("auth", "auth"); }"#,
        // استعارة شريحة غير مستخدمة في assert_eq!
        r#"fn main() { let prefix = &r[..4]; let _ = prefix; assert_eq!("auth", "auth"); }"#,
        // استعارة متغيرة بدل مشتركة
        r#"fn main() { let prefix = &mut r[..4]; assert_eq!(prefix, "auth"); }"#,
        // مصدر مختلف عن r/log
        r#"fn main() { let prefix = &other[..4]; assert_eq!(prefix, "auth"); }"#,
        // تظليل المتغير قبل assert_eq!
        r#"fn main() { let prefix = &r[..4]; let prefix = "auth"; assert_eq!(prefix, "auth"); }"#,
        // إعادة إسناد المتغير لقيمة نصية ثابتة قبل assert_eq!
        r#"fn main() { let mut prefix = &r[..4]; prefix = "auth"; assert_eq!(prefix, "auth"); }"#,
        // خروج الربط عن النطاق قبل assert_eq!
        r#"fn main() { { let prefix = &r[..4]; let _ = prefix; } assert_eq!(prefix, "auth"); }"#,
    ] {
        let p = ParsedSource::parse(invalid_body).unwrap();
        let body = p.fn_body("main").unwrap();
        assert!(
            !body.has_shared_slice_borrow_in_assert_eq(&["r", "log"]),
            "invalid slice borrow bypass must be rejected: {invalid_body}"
        );
    }
}

fn test_universal_quantifiers_and_cfg_attr_derives() {
    // 1) struct_field_is_private: universal across all matching structs (rejects decoys)
    let decoy_tuple_pub = r#"
        mod decoy { pub struct RawKey(u64); }
        mod vault { pub struct RawKey(pub u64); }
    "#;
    let p = ParsedSource::parse(decoy_tuple_pub).unwrap();
    assert!(
        !p.struct_field_is_private("RawKey", "0"),
        "decoy private RawKey must not bypass universal struct_field_is_private"
    );

    let decoy_named_pub = r#"
        mod decoy { pub struct OpaqueHandle { ptr: *mut u8 } }
        mod ffi { pub struct OpaqueHandle { pub ptr: *mut u8 } }
    "#;
    let p = ParsedSource::parse(decoy_named_pub).unwrap();
    assert!(
        !p.struct_field_is_private("OpaqueHandle", "ptr"),
        "decoy private OpaqueHandle must not bypass universal struct_field_is_private"
    );

    let all_private = r#"
        mod vault { pub struct RawKey(u64); }
    "#;
    assert!(
        ParsedSource::parse(all_private)
            .unwrap()
            .struct_field_is_private("RawKey", "0")
    );

    // 2) struct_field_type_contains_any_ident: universal across all matching structs
    let decoy_atomic = r#"
        mod decoy { struct AppState { in_flight: AtomicUsize } }
        struct AppState { in_flight: usize }
    "#;
    let p = ParsedSource::parse(decoy_atomic).unwrap();
    assert!(
        !p.struct_field_type_contains_any_ident(
            "AppState",
            "in_flight",
            &["AtomicUsize", "Mutex", "RwLock"]
        ),
        "decoy atomic AppState must not bypass universal struct_field_type_contains_any_ident"
    );

    // 3) has_trait_with_supertrait: universal across all matching traits
    let decoy_trait = r#"
        mod decoy {
            mod sealed { pub trait Sealed {} }
            pub trait TokenState: sealed::Sealed {}
        }
        pub trait TokenState {}
    "#;
    let p = ParsedSource::parse(decoy_trait).unwrap();
    assert!(
        !p.has_trait_with_supertrait("TokenState", "sealed::Sealed"),
        "decoy sealed trait must not bypass universal has_trait_with_supertrait"
    );

    // 4) struct_has_derive: universal + unwraps nested #[cfg_attr(..., derive(...))]
    let cfg_attr_derive = r#"
        #[cfg_attr(all(), derive(Debug, Clone))]
        struct Config { v: u8 }
    "#;
    let p = ParsedSource::parse(cfg_attr_derive).unwrap();
    assert!(p.struct_has_derive("Config", "Debug"));
    assert!(p.struct_has_derive("Config", "Clone"));
    assert!(!p.struct_has_derive("Config", "Copy"));

    let nested_cfg_attr_provable = r#"
        #[cfg_attr(all(), cfg_attr(true, derive(Debug)))]
        struct NestedCfg(u8);
    "#;
    assert!(
        ParsedSource::parse(nested_cfg_attr_provable)
            .unwrap()
            .struct_has_derive("NestedCfg", "Debug"),
        "provably-true nested cfg_attr must satisfy positive struct_has_derive (MustHold)"
    );

    let nested_cfg_attr_conditional = r#"
        #[cfg_attr(all(), cfg_attr(not(miri), derive(Debug)))]
        struct NestedCfg(u8);
    "#;
    let parsed_conditional = ParsedSource::parse(nested_cfg_attr_conditional).unwrap();
    assert!(
        !parsed_conditional.struct_has_derive("NestedCfg", "Debug"),
        "unknown-predicate nested cfg_attr(not(miri), ...) must NOT satisfy positive struct_has_derive (MustHold)"
    );
    assert!(
        parsed_conditional.type_implements_or_derives("NestedCfg", "Debug"),
        "unknown-predicate nested cfg_attr(not(miri), ...) MUST trigger negative type_implements_or_derives (MayHold)"
    );

    let decoy_derive = r#"
        mod decoy { #[derive(Debug)] struct Item(u8); }
        struct Item(u8);
    "#;
    assert!(
        !ParsedSource::parse(decoy_derive)
            .unwrap()
            .struct_has_derive("Item", "Debug"),
        "decoy struct with derive must not bypass universal struct_has_derive"
    );
}

fn test_macro_wrapped_unsafe_and_as_casts() {
    let macro_unsafe_no_safety = r#"
        macro_rules! run {
            ($e:expr) => { $e };
        }
        fn read_bad(p: *const u32) -> u32 {
            run!(unsafe { *p })
        }
    "#;
    let parsed = ParsedSource::parse(macro_unsafe_no_safety).unwrap();
    let body = parsed.fn_body("read_bad").unwrap();
    assert!(
        body.has_unsafe_block(),
        "has_unsafe_block must detect run!(unsafe {{ *p }})"
    );
    let safety_err = check_safety_comments_for_unsafe_blocks(macro_unsafe_no_safety)
        .expect_err("check_safety_comments_for_unsafe_blocks must reject run!(unsafe {{ *p }})");
    assert!(
        safety_err.contains("السطر 6"),
        "diagnostic must preserve exact line number of macro-wrapped unsafe, got: {safety_err}"
    );

    let macro_unsafe_with_safety = r#"
        macro_rules! run {
            ($e:expr) => { $e };
        }
        fn read_ok(p: *const u32) -> u32 {
            // SAFETY: caller guarantees valid pointer
            run!(unsafe { *p })
        }
    "#;
    assert!(
        check_safety_comments_for_unsafe_blocks(macro_unsafe_with_safety).is_ok(),
        "macro-wrapped unsafe preceded by // SAFETY: must pass"
    );

    let macro_as_cast = r#"
        macro_rules! run {
            ($e:expr) => { $e };
        }
        struct PtrWrap(*const u8);
        impl PtrWrap {
            fn addr_bad(&self) -> usize {
                run!(self.0 as usize)
            }
        }
    "#;
    let parsed_cast = ParsedSource::parse(macro_as_cast).unwrap();
    let imp = &parsed_cast.inherent_impls("PtrWrap")[0];
    assert!(
        imp.has_as_cast_to("usize"),
        "ImplQuery::has_as_cast_to must detect run!(self.0 as usize)"
    );
    assert!(
        parsed_cast
            .fn_body("addr_bad")
            .unwrap()
            .has_as_cast_to("usize"),
        "FnBody::has_as_cast_to must detect run!(self.0 as usize)"
    );

    // Custom DSL syntax that falls back to TokenTree scanning
    let dsl_macro = r#"
        fn dsl_bad(p: *const u8) -> usize {
            dsl!(mode => unsafe { *p }; cast => p as usize)
        }
    "#;
    let parsed_dsl = ParsedSource::parse(dsl_macro).unwrap();
    let dsl_body = parsed_dsl.fn_body("dsl_bad").unwrap();
    assert!(dsl_body.has_unsafe_block());
    assert!(dsl_body.has_as_cast_to("usize"));
    assert!(check_safety_comments_for_unsafe_blocks(dsl_macro).is_err());

    // Deeply nested macro tokens beyond depth 16 must terminate cleanly without stack overflow
    let deep_open = "a!(".repeat(24);
    let deep_close = ")".repeat(24);
    let deep_src = format!("fn deep() {{ {deep_open}1{deep_close}; }}");
    let deep_parsed = ParsedSource::parse(&deep_src).unwrap();
    assert!(!deep_parsed.fn_body("deep").unwrap().has_unsafe_block());
    assert!(check_safety_comments_for_unsafe_blocks(&deep_src).is_ok());
}

fn test_structured_predicates_and_return_paren_taint() {
    // 1) struct_has_repr
    let repr_src = r#"
        #[repr(align(64))]
        struct ShardCounter { hits: u64 }

        #[repr(C, packed)]
        struct WireFrameHeader { v: u8 }

        #[repr(transparent)]
        struct PackedPayloadLen(u32);

        #[cfg_attr(all(), repr(C))]
        struct AbiVtableHeader { v: u8 }
    "#;
    let p = ParsedSource::parse(repr_src).unwrap();
    assert!(p.struct_has_repr("ShardCounter", "align(64)"));
    assert!(!p.struct_has_repr("ShardCounter", "align(48)"));
    assert!(!p.struct_has_repr("ShardCounter", "C"));
    assert!(p.struct_has_repr("WireFrameHeader", "C"));
    assert!(p.struct_has_repr("WireFrameHeader", "packed"));
    assert!(p.struct_has_repr("PackedPayloadLen", "transparent"));
    assert!(p.struct_has_repr("AbiVtableHeader", "C"));

    // Decoy struct or unrelated ident `repr` must fail
    let decoy_repr = r#"
        mod decoy { #[repr(C)] struct AbiVtableHeader { v: u8 } }
        struct AbiVtableHeader { v: u8 }
    "#;
    assert!(
        !ParsedSource::parse(decoy_repr)
            .unwrap()
            .struct_has_repr("AbiVtableHeader", "C")
    );
    let fake_repr_ident = r#"
        const repr: usize = 64;
        struct ShardCounter { hits: u64 }
    "#;
    assert!(
        !ParsedSource::parse(fake_repr_ident)
            .unwrap()
            .struct_has_repr("ShardCounter", "align(64)")
    );

    // 2) struct_is_encapsulated_in_mod
    let encapsulated = r#"
        mod key_gate {
            pub struct KeyEnvelope<S> { key: [u8; 32], _s: core::marker::PhantomData<S> }
        }
        fn main() {}
    "#;
    assert!(
        ParsedSource::parse(encapsulated)
            .unwrap()
            .struct_is_encapsulated_in_mod("KeyEnvelope")
    );

    let root_level = r#"
        struct KeyEnvelope<S> { key: [u8; 32], _s: core::marker::PhantomData<S> }
        fn main() {}
    "#;
    assert!(
        !ParsedSource::parse(root_level)
            .unwrap()
            .struct_is_encapsulated_in_mod("KeyEnvelope")
    );

    let decoy_mixed_mod = r#"
        mod key_gate { pub struct KeyEnvelope(u8); }
        struct KeyEnvelope(u8);
        fn main() {}
    "#;
    assert!(
        !ParsedSource::parse(decoy_mixed_mod)
            .unwrap()
            .struct_is_encapsulated_in_mod("KeyEnvelope")
    );

    // 3) type_implements_or_derives
    let derive_and_impl_src = r#"
        #[derive(Debug, Clone)]
        struct HelperMeta(u8);

        #[cfg_attr(all(), derive(Copy))]
        struct TargetA(u32);

        struct TargetB(u32);
        impl Clone for TargetB {
            fn clone(&self) -> Self { Self(self.0) }
        }
    "#;
    let p = ParsedSource::parse(derive_and_impl_src).unwrap();
    assert!(p.type_implements_or_derives("TargetA", "Copy"));
    assert!(!p.type_implements_or_derives("TargetA", "Clone"));
    assert!(p.type_implements_or_derives("TargetB", "Clone"));
    assert!(!p.type_implements_or_derives("TargetB", "Copy"));
    assert!(p.type_implements_or_derives("HelperMeta", "Debug"));

    // 4) FnBody::contains_associated_call (direct + UFCS)
    for valid in [
        "fn fetch_one<T: for<'r> FromRow<'r>>() -> T { let row = b\"x\"; T::from_row(row) }",
        "fn fetch_one<T: for<'r> FromRow<'r>>() -> T { let row = b\"x\"; <T as FromRow>::from_row(row) }",
        "fn fetch_one<T: for<'r> FromRow<'r>>() -> T { let row = b\"x\"; <T as crate::FromRow<'_>>::from_row(row) }",
    ] {
        let p = ParsedSource::parse(valid).unwrap();
        let body = p.fn_body("fetch_one").unwrap();
        assert!(
            body.contains_associated_call("T", "from_row"),
            "contains_associated_call must accept: {valid}"
        );
    }
    let wrong_call = "fn fetch_one<T>() { Other::from_row(b\"x\"); }";
    assert!(
        !ParsedSource::parse(wrong_call)
            .unwrap()
            .fn_body("fetch_one")
            .unwrap()
            .contains_associated_call("T", "from_row")
    );

    // 5) TaintAnalyzer: short-circuit inside return { ... } and parenthesized blocks
    for leak_src in [
        r#"
        fn verify(input: &[u8]) -> bool {
            return {
                let s = compute_tag();
                s == input
            };
        }
        "#,
        r#"
        fn verify(input: &[u8]) -> bool {
            ({
                let s = compute_tag();
                s == input
            })
        }
        "#,
    ] {
        let p = ParsedSource::parse(leak_src).unwrap();
        let body = p.fn_body("verify").unwrap();
        assert!(
            body.has_short_circuit_on_secret_bindings(&["compute_tag"], &[], &["ct_eq"]),
            "TaintAnalyzer must detect short-circuit inside return/paren block: {leak_src}"
        );
    }
}

fn test_drill_contract_and_verifier_sealing_audit() {
    // 1) DrillContract composable profile + automatic SAFETY comment check
    let contract = DrillContract::new("sample_drill.rs")
        .sealed_typestate(
            &["Unverified", "Verified"],
            Some(("TokenState", "sealed::Sealed")),
            "AuthToken",
            &["subject", "_state"],
            true,
        )
        .require_struct_repr("AbiHeader", "C")
        .forbid_trait_on_type("AbiHeader", "Copy")
        .require_unsafe_in_fn("read_hdr");

    let valid_contract_src = r#"
        mod auth {
            mod sealed { pub trait Sealed {} }
            pub trait TokenState: sealed::Sealed {}
            pub struct Unverified(());
            pub struct Verified(());
            pub struct AuthToken<S: TokenState> {
                subject: String,
                _state: core::marker::PhantomData<fn() -> S>,
            }
        }
        #[derive(Debug)]
        struct HelperDebug(u8);
        #[repr(C)]
        struct AbiHeader { v: u8 }
        unsafe fn read_hdr(p: *const AbiHeader) -> u8 {
            // SAFETY: caller guarantees valid pointer
            unsafe { (*p).v }
        }
    "#;
    assert!(
        contract.verify(valid_contract_src).is_ok(),
        "valid DrillContract fixture must pass: {:?}",
        contract.verify(valid_contract_src)
    );

    let missing_safety_src =
        valid_contract_src.replace("// SAFETY: caller guarantees valid pointer\n", "");
    let pub_field_src = valid_contract_src.replace("subject: String,", "pub subject: String,");
    let wrong_repr_src = valid_contract_src.replace("#[repr(C)]", "#[repr(transparent)]");
    let copy_hdr_src = valid_contract_src.replace("#[repr(C)]", "#[repr(C)]\n#[derive(Copy)]");

    contract.assert_rejects_bypasses(&[
        ("missing SAFETY comment", &missing_safety_src),
        ("public AuthToken field", &pub_field_src),
        ("wrong repr on AbiHeader", &wrong_repr_src),
        ("forbidden Copy derive on AbiHeader", &copy_hdr_src),
    ]);

    assert_guard_rejects_bypasses(
        "sample_drill.rs",
        |_, src| contract.verify(src),
        &[("empty stub", "fn main() {}")],
    );

    // 2) Verifier-sealing & secret-derive audit checker
    let bad_verifier_src = r#"
        pub trait TokenVerifier {
            fn verify(&self, raw: &[u8]) -> bool;
        }

        #[derive(Debug, Clone)]
        pub struct HmacTokenVerifier {
            signing_key: [u8; 32],
        }

        #[cfg_attr(all(), derive(PartialEq, Eq))]
        pub struct SecretKeyWrapper([u8; 32]);
    "#;
    let findings = audit_verifier_sealing(bad_verifier_src).unwrap();
    assert_eq!(findings.len(), 3, "expected 3 findings, got: {findings:?}");
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait
                && f.item_name == "TokenVerifier")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive
                && f.item_name == "HmacTokenVerifier")
    );
    assert!(
        findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive
                && f.item_name == "SecretKeyWrapper")
    );
    assert!(check_verifier_sealing(bad_verifier_src).is_err());

    let good_verifier_src = r#"
        mod sealed {
            pub trait Sealed {}
        }

        pub trait TokenVerifier: sealed::Sealed {
            fn verify(&self, raw: &[u8]) -> bool;
        }

        trait InternalHelperVerifier {
            fn check(&self) -> bool;
        }

        // Struct whose secret fields are wrapped in redacted secret-primitives types
        #[derive(Debug)]
        pub struct RedactedHmacVerifier {
            signing_key: secret_primitives::SecretKeyBytes<32>,
            backup_token: Option<SecretString>,
            expected_digest: CtDigest32,
            _marker: core::marker::PhantomData<()>,
        }

        // Plain non-secret config struct deriving Debug/Clone/PartialEq/Eq is allowed
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct PolicyConfig {
            max_retries: u32,
        }
    "#;
    let good_findings = audit_verifier_sealing(good_verifier_src).unwrap();
    assert!(
        good_findings.is_empty(),
        "sealed verifier and redacted secret-primitives structs must not be flagged: {good_findings:?}"
    );
    assert!(check_verifier_sealing(good_verifier_src).is_ok());

    // 3) Sealing bypass attempts must be rejected by check_verifier_sealing
    let sealing_bypasses = [
        (
            "top-level pub trait Sealed",
            r#"
                pub trait Sealed {}
                pub trait TokenVerifier: Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub mod sealed",
            r#"
                pub mod sealed {
                    pub trait Sealed {}
                }
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub(crate) mod sealed",
            r#"
                pub(crate) mod sealed {
                    pub trait Sealed {}
                }
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub(super) mod sealed",
            r#"
                pub(super) mod sealed {
                    pub trait Sealed {}
                }
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub use sealed::Sealed",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                pub use sealed::Sealed;
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub use sealed::{Sealed, Other}",
            r#"
                mod sealed {
                    pub trait Sealed {}
                    pub struct Other;
                }
                pub use sealed::{Sealed, Other};
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub use sealed::*",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                pub use sealed::*;
                pub trait TokenVerifier: sealed::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "pub(crate) use sealed::Sealed with bare Sealed bound",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                pub(crate) use sealed::Sealed;
                pub trait TokenVerifier: Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
    ];
    for (label, src) in sealing_bypasses {
        let bypass_findings = audit_verifier_sealing(src).unwrap();
        assert!(
            bypass_findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait
                    && f.item_name == "TokenVerifier"),
            "expected UnsealedVerifierTrait for bypass `{label}`, got: {bypass_findings:?}"
        );
        assert!(
            check_verifier_sealing(src).is_err(),
            "check_verifier_sealing must reject `{label}`"
        );
    }

    // Valid private `mod private` sealing and private `use sealed::Sealed;` must pass
    let valid_sealing_variants = [
        (
            "mod private::Sealed",
            r#"
                mod private {
                    pub trait Sealed {}
                }
                pub trait PasswordVerifier: private::Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
        (
            "private use sealed::Sealed with bare Sealed bound",
            r#"
                mod sealed {
                    pub trait Sealed {}
                }
                use sealed::Sealed;
                pub trait SessionVerifier: Sealed {
                    fn verify(&self, raw: &[u8]) -> bool;
                }
            "#,
        ),
    ];
    for (label, src) in valid_sealing_variants {
        assert!(
            check_verifier_sealing(src).is_ok(),
            "check_verifier_sealing must accept `{label}`, got: {:?}",
            check_verifier_sealing(src)
        );
    }
}

fn test_typed_taint_loop_branches_select_combinators_and_secret_flow() {
    // 1) قبول المراكمات البتّية المشروعة (`BitwiseAccumulator`) خارج الحلقات
    let valid_accumulators = [
        (
            ".fold() with ^ and | and diff == 0",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b.iter()).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                diff == 0
            }
            "#,
        ),
        (
            ".fold() with black_box(diff) == 0",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (*x ^ *y));
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            ".fold() with black_box(diff).eq(&0)",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                std::hint::black_box(diff).eq(&0)
            }
            "#,
        ),
        (
            "Expr::Assign diff = diff | (x ^ y) in for-zip loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff = diff | (x ^ y);
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "Expr::Assign diff = diff | (a[i] ^ b[i]) and local black_box binding",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    diff = diff | (a[i] ^ b[i]);
                }
                let final_diff = std::hint::black_box(diff);
                final_diff == 0
            }
            "#,
        ),
        (
            "match on non-secret with bitwise accumulator inside arm",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                match a.len() == b.len() {
                    false => false,
                    true => {
                        let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                        std::hint::black_box(diff) == 0
                    }
                }
            }
            "#,
        ),
        (
            "macro block containing bitwise accumulator",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| acc | (x ^ y));
                dbg!(std::hint::black_box(diff) == 0)
            }
            "#,
        ),
        (
            "ct_eq_sample for-zip bitwise OR accumulator with black_box",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() {
                    return false;
                }
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff |= x ^ y;
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
    ];
    for (label, src) in valid_accumulators {
        let parsed = ParsedSource::parse(src).expect("valid accumulator snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            !body.has_short_circuit_on_params(&[]),
            "valid BitwiseAccumulator `{label}` must be accepted"
        );
    }

    // 2) رفض black_box على الشرائح السرّية وجميع أساليب القصر الجديدة وصيغها المؤهّلة
    let new_short_circuit_bypasses = [
        ("black_box(a) == b", "std::hint::black_box(a) == b"),
        ("black_box(a).eq(b)", "std::hint::black_box(a).eq(b)"),
        ("a.starts_with(b)", "a.starts_with(b)"),
        ("a.ends_with(b)", "a.ends_with(b)"),
        ("a.strip_prefix(b)", "a.strip_prefix(b) == Some(&[][..])"),
        ("a.strip_suffix(b)", "a.strip_suffix(b) == Some(&[][..])"),
        ("UFCS <[u8]>::starts_with", "<[u8]>::starts_with(a, b)"),
        (
            "UFCS <[u8]>::strip_prefix",
            "<[u8]>::strip_prefix(a, b).is_some()",
        ),
        (
            "iter .rfind()",
            "a.iter().zip(b).rfind(|(x, y)| x != y).is_none()",
        ),
        (
            "iter .rposition()",
            "a.iter().zip(b).rposition(|(x, y)| x != y).is_none()",
        ),
        (
            "iter .filter().next()",
            "a.iter().zip(b).filter(|(x, y)| x != y).next().is_none()",
        ),
        (
            "iter .take_while()",
            "a.iter().zip(b).take_while(|(x, y)| x == y).count() == a.len()",
        ),
        (
            "iter .skip_while()",
            "a.iter().zip(b).skip_while(|(x, y)| x == y).next().is_none()",
        ),
        (
            "Iterator::filter",
            "core::iter::Iterator::filter(a.iter().zip(b), |(x, y)| x != y).next().is_none()",
        ),
        (
            "DoubleEndedIterator::rfind",
            "core::iter::DoubleEndedIterator::rfind(&mut a.iter().zip(b), |(x, y)| x != y).is_none()",
        ),
    ];
    for (label, expr) in new_short_circuit_bypasses {
        let src = format!("fn ct_eq(a: &[u8], b: &[u8]) -> bool {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid bypass snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "short-circuit bypass `{label}` must be rejected"
        );
    }

    // 3) كشف التفرّع الشرطي على الأسرار أو تعابير XOR المركّبة داخل الحلقات و .fold()
    let loop_branch_bypasses = [
        (
            "if (a[i] ^ b[i]) != 0 inside for loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    if (a[i] ^ b[i]) != 0 {
                        diff |= 1;
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "match a[i] ^ b[i] inside for loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    match a[i] ^ b[i] {
                        0 => {}
                        _ => diff |= 1,
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "if diff != 0 inside for loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                if a.len() != b.len() { return false; }
                let mut diff = 0u8;
                for i in 0..a.len() {
                    diff |= a[i] ^ b[i];
                    if diff != 0 {
                        diff = 1;
                    }
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "while loop condition referencing secret XOR",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut i = 0;
                while i < a.len() && (a[i] ^ b[i]) == 0 {
                    i += 1;
                }
                i == a.len()
            }
            "#,
        ),
        (
            "if branch inside .fold() closure",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let diff = a.iter().zip(b).fold(0u8, |acc, (&x, &y)| {
                    if (x ^ y) != 0 { 1 } else { acc }
                });
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "macro-wrapped loop branch on secret XOR",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = 0u8;
                for i in 0..a.len() {
                    dbg!(if (a[i] ^ b[i]) != 0 { diff |= 1; });
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
    ];
    for (label, src) in loop_branch_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid loop-branch bypass");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "loop secret-branch bypass `{label}` must be rejected"
        );
    }

    // 4) توسيع has_index_or_loop_or_bool_combinator لرفض مركّبات Option/Result وفهرسة المكررات
    let select_combinator_bypasses = [
        ("checked_sub + map_or", "c.checked_sub(1).map_or(b, |_| a)"),
        (
            "checked_sub + map_or_else",
            "c.checked_sub(1).map_or_else(|| b, |_| a)",
        ),
        ("unwrap_or", "Some(a).unwrap_or(b)"),
        ("unwrap_or_else", "Some(a).unwrap_or_else(|| b)"),
        (
            "into_iter + nth",
            "[b, a].into_iter().nth(usize::from(c & 1)).unwrap()",
        ),
        (
            "iter + nth",
            "*[b, a].iter().nth(usize::from(c & 1)).unwrap()",
        ),
        (
            "Option::map_or UFCS",
            "Option::map_or(u8::checked_sub(c, 1), b, |_| a)",
        ),
        (
            "Iterator::nth UFCS",
            "Iterator::nth(&mut IntoIterator::into_iter([b, a]), usize::from(c & 1)).unwrap()",
        ),
    ];
    for (label, expr) in select_combinator_bypasses {
        let src = format!("fn ct_select(c: u8, a: u8, b: u8) -> u8 {{ {expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid ct_select combinator bypass");
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            body.has_index_or_loop_or_bool_combinator(),
            "ct_select combinator bypass `{label}` must be rejected"
        );
    }

    // 5) التحقق من تدفّق الوسيط السرّي `has_call_with_secret_arg` وإحباط الاستدعاءات الوهمية
    let real_flow = ParsedBlock::parse(
        r#"
        let tag = compute_educational_gateway_tag(key, &transcript);
        if !ct_eq(&tag, mac) { return false; }
        let pkce_buf = SecretBuf::new(*policy.expected_pkce_digest);
        pkce_buf.constant_time_eq(&actual_pkce)
        "#,
    )
    .unwrap();
    assert!(real_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq"],
        &["compute_educational_gateway_tag"],
        &[],
    ));
    assert!(real_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"],
        &[],
        &["expected_pkce_digest"],
    ));

    let decoy_flow = ParsedBlock::parse(
        r#"
        let _tag = compute_educational_gateway_tag(key, &transcript);
        let _ = ct_eq(&[0u8; 32], &[0u8; 32]);
        let _ = ct_eq(&[1u8; 32], &[1u8; 32]);
        "#,
    )
    .unwrap();
    assert!(!decoy_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq"],
        &["compute_educational_gateway_tag"],
        &[],
    ));
    assert!(!decoy_flow.as_body().has_call_with_secret_arg(
        &["ct_eq", "constant_time_eq", "ct_verify_pkce_s256_digest"],
        &[],
        &["expected_pkce_digest"],
    ));
}

fn test_part1_forbid_warnings_custom_drills_includes_and_macro_rules() {
    let scratch = ex_guard_kit::drills::TempDirGuard::new("part1_drills");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    // 1) File inclusion & #[path = ...] directives rejected across Binary and Custom drills
    let inclusion_cases = [
        (
            "include_macro.rs",
            r#"
include!("other.rs");
fn main() {}
"#,
        ),
        (
            "include_str_macro.rs",
            r#"
fn main() {
    let _ = include_str!("other.rs");
}
"#,
        ),
        (
            "include_bytes_macro.rs",
            r#"
fn main() {
    let _ = include_bytes!("other.rs");
}
"#,
        ),
        (
            "path_attr.rs",
            r#"
#[path = "other.rs"]
mod hidden;
fn main() {}
"#,
        ),
    ];
    for (file_name, src) in inclusion_cases {
        fs::write(drills_dir.join(file_name), src).unwrap();
        let failures = DrillSuite::new("part1_include_bin", scratch.path())
            .with_drills_dir(&drills_dir)
            .add_binary(file_name)
            .run_collecting_errors();
        assert_eq!(
            failures.len(),
            1,
            "DrillSuite must reject file inclusion directive in `{file_name}`"
        );
        assert!(
            failures[0].contains("انتهاك حارس تضمين الملفات"),
            "expected Arabic file inclusion guard error for `{file_name}`, got: {}",
            failures[0]
        );
    }

    // 2) DrillKind::Custom must enforce BOTH blanket lint suppression and file inclusion guards
    let custom_allow_src = r#"
#![allow(warnings)]
pub fn answer() -> u32 { 42 }
"#;
    fs::write(drills_dir.join("custom_allow.rs"), custom_allow_src).unwrap();
    let custom_allow_failures = DrillSuite::new("part1_custom_allow", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_custom("custom_allow.rs", |_, _| Ok(()))
        .run_collecting_errors();
    assert_eq!(
        custom_allow_failures.len(),
        1,
        "DrillKind::Custom must reject #![allow(warnings)]"
    );
    assert!(
        custom_allow_failures[0].contains("انتهاك حارس التحذيرات الشامل"),
        "expected centralized lint guard error on Custom drill, got: {}",
        custom_allow_failures[0]
    );

    let custom_include_src = r#"
#[path = "hidden.rs"]
mod hidden;
"#;
    fs::write(drills_dir.join("custom_include.rs"), custom_include_src).unwrap();
    let custom_include_failures = DrillSuite::new("part1_custom_include", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_custom("custom_include.rs", |_, _| Ok(()))
        .run_collecting_errors();
    assert_eq!(
        custom_include_failures.len(),
        1,
        "DrillKind::Custom must reject #[path = ...]"
    );
    assert!(
        custom_include_failures[0].contains("انتهاك حارس تضمين الملفات"),
        "expected file inclusion guard error on Custom drill, got: {}",
        custom_include_failures[0]
    );

    // 3) compile_and_run_driver (via add_lib_with_driver) enforces `-F warnings` on driver binary
    let lib_src = "pub fn compute() -> u32 { 7 }\n";
    fs::write(drills_dir.join("driver_target.rs"), lib_src).unwrap();
    let driver_warn_src = r#"
#[allow(warnings)]
fn main() {
    let unused = 123;
    assert_eq!(driver_target_lib::compute(), 7);
}
"#;
    let driver_failures = DrillSuite::new("part1_driver_forbid", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_lib_with_driver(
            "driver_target.rs",
            "driver_target_lib",
            false,
            driver_warn_src,
        )
        .run_collecting_errors();
    assert_eq!(
        driver_failures.len(),
        1,
        "add_lib_with_driver must fail when driver uses #[allow(warnings)] under -F warnings"
    );
    assert!(
        driver_failures[0].contains("فشل تحقق عقد الأنواع في سائق الاختبار"),
        "expected driver compile failure under -F warnings, got: {}",
        driver_failures[0]
    );

    // 5) macro_rules! hiding #[allow(warnings)] / #![allow(warnings)] caught by AST guard
    let macro_allow_warnings = r#"
macro_rules! silence {
    ($item:item) => {
        #[allow(warnings)]
        $item
    };
}
silence! { fn helper() { let unused = 1; } }
fn main() { helper(); }
"#;
    fs::write(
        drills_dir.join("macro_allow_warnings.rs"),
        macro_allow_warnings,
    )
    .unwrap();
    let macro_warn_failures = DrillSuite::new("part1_macro_allow", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("macro_allow_warnings.rs")
        .run_collecting_errors();
    assert_eq!(
        macro_warn_failures.len(),
        1,
        "macro_rules! emitting #[allow(warnings)] must be rejected"
    );
    assert!(
        macro_warn_failures[0].contains("انتهاك حارس التحذيرات الشامل"),
        "expected centralized lint guard error for macro_rules! allow(warnings), got: {}",
        macro_warn_failures[0]
    );

    // 6) macro_rules! containing undocumented `unsafe { ... }` rejected by check_safety_comments_for_unsafe_blocks
    let macro_undoc_unsafe = r#"
macro_rules! raw_deref {
    ($p:expr) => {
        unsafe { *$p }
    };
}
fn main() {
    let x = 5u8;
    assert_eq!(raw_deref!(&raw const x), 5);
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(macro_undoc_unsafe).is_err(),
        "undocumented unsafe block inside macro_rules! must be rejected"
    );

    let macro_doc_unsafe = r#"
macro_rules! raw_deref {
    ($p:expr) => {
        // SAFETY: caller guarantees `$p` is valid and aligned.
        unsafe { *$p }
    };
}
fn main() {
    let x = 5u8;
    assert_eq!(raw_deref!(&raw const x), 5);
}
"#;
    assert!(
        check_safety_comments_for_unsafe_blocks(macro_doc_unsafe).is_ok(),
        "documented unsafe block inside macro_rules! must pass"
    );
}

fn test_part2_cfg_spoofing_use_aliases_and_negative_trait_proof() {
    // 1) #[cfg(not(test))] rejected in ParsedSource::parse
    let cfg_not_test = r#"
#[cfg(not(test))]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a == b
}
pub fn ok() -> u8 { 1 }
"#;
    assert!(
        ParsedSource::parse(cfg_not_test).is_err(),
        "#[cfg(not(test))] item must be rejected by ParsedSource::parse"
    );

    // 2) #[cfg(test)] shadowing a production symbol rejected
    let cfg_test_shadow_fn = r#"
pub fn verify(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len()
}
#[cfg(test)]
pub fn verify(a: &[u8], b: &[u8]) -> bool {
    a == b
}
"#;
    assert!(
        ParsedSource::parse(cfg_test_shadow_fn).is_err(),
        "#[cfg(test)] fn shadowing production fn must be rejected"
    );

    let cfg_test_shadow_struct = r#"
pub struct Secret(u8);
#[cfg(test)]
pub struct Secret(pub u8);
"#;
    assert!(
        ParsedSource::parse(cfg_test_shadow_struct).is_err(),
        "#[cfg(test)] struct shadowing production struct must be rejected"
    );

    // 3) Legitimate #[cfg(test)] mod tests { ... } and #![cfg_attr(not(test), no_std)] accepted
    let legit_cfg = r#"
#![cfg_attr(not(test), no_std)]
pub fn add(a: u32, b: u32) -> u32 { a + b }
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn works() { assert_eq!(add(1, 2), 3); }
}
"#;
    let parsed_legit =
        ParsedSource::parse(legit_cfg).expect("legitimate cfg(test) mod tests must parse");
    assert!(parsed_legit.fn_body("add").is_some());
    assert!(parsed_legit.fn_body("works").is_none());

    // 4) Trait `use ... as Alias` resolution (direct and chained)
    let aliased_derive = r#"
use core::marker::Copy as K;
use core::clone::Clone as C;
#[derive(K, C)]
pub struct OneShotNonce([u8; 12]);
"#;
    let parsed_alias_derive = ParsedSource::parse(aliased_derive).unwrap();
    assert!(parsed_alias_derive.struct_has_derive("OneShotNonce", "Copy"));
    assert!(parsed_alias_derive.struct_has_derive("OneShotNonce", "Clone"));
    assert!(parsed_alias_derive.type_implements_or_derives("OneShotNonce", "Copy"));
    assert!(
        DrillContract::new("alias_derive.rs")
            .forbid_trait_on_type("OneShotNonce", "Copy")
            .verify(aliased_derive)
            .is_err()
    );

    let aliased_impl_chained = r#"
use core::marker::Copy as FirstCopy;
use FirstCopy as SecondCopy;
use core::clone::Clone as MyClone;
pub struct WritePermit(());
impl MyClone for WritePermit {
    fn clone(&self) -> Self { Self(()) }
}
impl SecondCopy for WritePermit {}
"#;
    let parsed_alias_impl = ParsedSource::parse(aliased_impl_chained).unwrap();
    assert!(parsed_alias_impl.has_trait_impl_for("Copy", "WritePermit"));
    assert!(parsed_alias_impl.has_trait_impl_for("Clone", "WritePermit"));
    assert!(parsed_alias_impl.type_implements_or_derives("WritePermit", "Copy"));
    assert!(
        DrillContract::new("alias_impl.rs")
            .forbid_trait_on_type("WritePermit", "Copy")
            .verify(aliased_impl_chained)
            .is_err()
    );

    // 5) Compiler-enforced negative trait proof via DrillSuite::forbid_trait_compile_fail
    let scratch = ex_guard_kit::drills::TempDirGuard::new("part2_neg_trait");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    let non_copy_drill = r#"
mod audit {
    pub struct WritePermit(());
    impl WritePermit {
        pub fn new() -> Self { Self(()) }
    }
}
fn main() {
    let _p = audit::WritePermit::new();
}
"#;
    fs::write(drills_dir.join("good_linear.rs"), non_copy_drill).unwrap();
    let good_failures = DrillSuite::new("part2_good_linear", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("good_linear.rs")
        .forbid_trait_compile_fail("good_linear.rs", "audit::WritePermit", "Copy")
        .forbid_trait_compile_fail("good_linear.rs", "audit::WritePermit", "Clone")
        .run_collecting_errors();
    assert!(
        good_failures.is_empty(),
        "non-Copy/non-Clone type must pass negative trait proof: {good_failures:?}"
    );

    // Even if Copy is added via a macro (bypassing pure AST struct_has_derive), rustc catches it!
    let macro_copy_drill = r#"
macro_rules! sneaky_copy {
    ($t:ty) => {
        impl Clone for $t {
            fn clone(&self) -> Self { *self }
        }
        impl Copy for $t {}
    };
}
mod audit {
    pub struct WritePermit(());
    sneaky_copy!(WritePermit);
    impl WritePermit {
        pub fn new() -> Self { Self(()) }
    }
}
fn main() {
    let p = audit::WritePermit::new();
    let _p2 = p;
    let _p3 = p;
}
"#;
    fs::write(drills_dir.join("sneaky_copy.rs"), macro_copy_drill).unwrap();
    let sneaky_failures = DrillSuite::new("part2_sneaky_copy", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary("sneaky_copy.rs")
        .forbid_trait_compile_fail("sneaky_copy.rs", "audit::WritePermit", "Copy")
        .run_collecting_errors();
    assert_eq!(
        sneaky_failures.len(),
        1,
        "negative trait proof must reject macro-emitted Copy impl"
    );
    assert!(
        sneaky_failures[0].contains("انتهاك إثبات المترجم"),
        "expected Arabic negative trait proof failure, got: {}",
        sneaky_failures[0]
    );
}

fn test_part3_taint_let_else_ordering_iterators_closures_nested_fn_and_reduce() {
    // 1) let ... else in ct_select flagged by FnBody::has_branch()
    let let_else_select = ParsedSource::parse(
        "pub fn ct_select(choice: u8, a: u8, b: u8) -> u8 { let 1 = (choice & 1) else { return b; }; a }",
    )
    .unwrap();
    assert!(
        let_else_select.fn_body("ct_select").unwrap().has_branch(),
        "let ... else must be flagged by FnBody::has_branch()"
    );

    // 2) let ... else inside loop on secret + continue early exit
    let let_else_loop_ct_eq = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for i in 0..a.len() {
                let 0 = (a[i] ^ b[i]) else { diff |= 1; continue; };
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    let let_else_loop_body = let_else_loop_ct_eq.fn_body("ct_eq").unwrap();
    assert!(
        let_else_loop_body.has_short_circuit_on_params(&[]),
        "secret-tainted let ... else inside loop must be flagged"
    );
    assert!(
        let_else_loop_body.has_loop_early_exit(),
        "continue inside loop must be flagged by has_loop_early_exit()"
    );

    // Non-secret let ... else outside loop must NOT be falsely flagged
    let non_secret_let_else = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let Some(len) = Some(a.len()) else { return false; };
            if len != b.len() { return false; }
            let mut diff = 0u8;
            for i in 0..len {
                diff |= a[i] ^ b[i];
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    assert!(
        !non_secret_let_else
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "non-secret let ... else outside loop must not be falsely flagged"
    );

    // 3) Ordering operators, ordering methods, missing iterator combinators, tainted closure, nested fn
    let ct_eq_bypasses = [
        (
            "lt/gt operators",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { !(a < b) && !(a > b) }",
        ),
        (
            "le/ge operators",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a <= b && a >= b }",
        ),
        (
            "slice .lt()",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { !a.lt(b) && !b.lt(a) }",
        ),
        (
            "PartialOrd::le",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { std::cmp::PartialOrd::le(a, b) && std::cmp::PartialOrd::ge(a, b) }",
        ),
        (
            "find_map",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).find_map(|(x, y)| (x != y).then_some(())).is_none() }",
        ),
        (
            "filter_map",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).filter_map(|(x, y)| (x != y).then_some(())).next().is_none() }",
        ),
        (
            "eq_by",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().eq_by(b, |x, y| x == y) }",
        ),
        (
            "cmp_by",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().cmp_by(b, |x, y| x.cmp(y)).is_eq() }",
        ),
        (
            "partial_cmp_by",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().partial_cmp_by(b, |x, y| x.partial_cmp(y)).is_some() }",
        ),
        (
            "try_reduce",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).map(|(&x, &y)| x ^ y).try_reduce(|acc, d| if d == 0 { Some(acc) } else { None }).is_some() }",
        ),
        (
            "try_find",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).try_find(|(x, y)| Ok::<bool, ()>(x != y)).is_ok() }",
        ),
        (
            "try_rfold",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).try_rfold((), |_, (x, y)| if x == y { Some(()) } else { None }).is_some() }",
        ),
        (
            "tainted map closure branch",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.iter().zip(b).map(|(&x, &y)| if x != y { 1u8 } else { 0u8 }).fold(0u8, |acc, d| acc | d) == 0 }",
        ),
        (
            "nested fn helper",
            "pub fn ct_eq(a: &[u8], b: &[u8]) -> bool { fn h(x: &[u8], y: &[u8]) -> bool { x == y } h(a, b) }",
        ),
    ];
    for (label, src) in ct_eq_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid bypass snippet");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "Part 3 bypass `{label}` must be rejected"
        );
    }

    // 4) Decoy safe_ct_calls inside block must NOT sanitize a secret binding
    let decoy_block = ParsedBlock::parse(
        r#"
        let tag = { let _ = ct_eq(&[0], &[0]); compute_tag(key) };
        if tag == mac { return true; }
        "#,
    )
    .unwrap();
    assert!(
        decoy_block.as_body().has_short_circuit_on_secret_bindings(
            &["compute_tag"],
            &[],
            &["ct_eq"]
        ),
        "decoy ct_eq call inside block must not sanitize secret binding"
    );

    // 5) Positive case: bitwise Iterator::reduce + unwrap_or(0) + black_box(diff) == 0 must PASS
    let reduce_ok = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let diff = a
                .iter()
                .zip(b.iter())
                .map(|(&x, &y)| x ^ y)
                .reduce(|acc, d| acc | d)
                .unwrap_or(0);
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    assert!(
        !reduce_ok
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "valid bitwise Iterator::reduce + unwrap_or(0) must be accepted"
    );
}

fn test_semantic_ast_predicates_and_literal_spoofing() {
    // 1) enum_has_variants
    let valid_enum = ParsedSource::parse(
        "pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }",
    )
    .unwrap();
    assert!(valid_enum.enum_has_variants(
        "FetchSite",
        &[
            "SameOrigin",
            "SameSite",
            "CrossSite",
            "NoneHeader",
            "Unknown"
        ]
    ));
    assert!(!valid_enum.enum_has_variants("FetchSite", &["SameOrigin", "MissingVariant"]));

    for lit in [
        "\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
        "r#\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"#",
        "c\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
    ] {
        let spoof = format!("fn f() {{ let _s = {lit}; }}");
        let parsed = ParsedSource::parse(&spoof).unwrap();
        assert!(
            !parsed.enum_has_variants("FetchSite", &["SameOrigin", "Unknown"]),
            "enum_has_variants must ignore literal {lit}"
        );
    }

    // 2) has_try_operator, has_int_literal, has_int_array_literal, has_shift_by_const
    let real_fn = ParsedSource::parse(
        r#"
        fn real_ops(r: &mut String, x: u64, data: &[u8]) -> Result<usize, ()> {
            let mut state = [10, 20, 30, 40];
            let [a, b, c, d] = &mut state;
            *a += 1;
            let _ = (b, c, d);
            let _re = &mut *r;
            let _v = x << 1;
            let _w = x >> 4u8;
            let _t = data[0];
            let _u = data[7];
            let _sz = core::mem::size_of::<ShardCounter>();
            let _ch = data.chunks_exact(8);
            let (_ac, _): (&[[u8; 8]], _) = data.as_chunks::<8>();
            let _rep = [0u32; 8];
            let _q = Ok::<usize, ()>(13)?;
            assert_eq!(state, [15, 25, 28, 38]);
            assert_eq!("SessionSecret([REDACTED])", "SessionSecret([REDACTED])");
            Ok(13)
        }
        "#,
    )
    .unwrap();
    let body = real_fn.fn_body("real_ops").unwrap();
    assert!(body.has_try_operator());
    assert!(body.has_int_literal(13));
    assert!(!body.has_int_literal(999));
    assert!(body.has_int_array_literal(&[10, 20, 30, 40]));
    assert!(body.has_int_array_literal(&[15, 25, 28, 38]));
    assert!(!body.has_int_array_literal(&[1, 2, 3, 4]));
    assert!(body.has_shift_by_const("<<", 1));
    assert!(body.has_shift_by_const(">>", 4));
    assert!(!body.has_shift_by_const("<<", 2));
    assert!(body.contains_method_or_path_call("chunks_exact"));
    assert!(body.contains_method_or_path_call("size_of"));
    assert!(body.has_call_with_type_arg("size_of", "ShardCounter"));
    assert!(!body.has_call_with_type_arg("size_of", "OtherType"));
    assert!(body.has_call_with_int_arg("chunks_exact", 8));
    assert!(!body.has_call_with_int_arg("chunks_exact", 4));
    assert!(body.has_call_with_const_int_generic("as_chunks", 8));
    assert!(!body.has_call_with_const_int_generic("as_chunks", 4));
    assert!(body.has_array_type_len("u8", 8));
    assert!(body.has_array_len_const(8));
    assert!(body.has_index_expr());
    assert!(body.has_index_by_int(0));
    assert!(body.has_index_by_int(7));
    assert!(!body.has_index_by_int(3));
    assert!(body.has_mut_reborrow("r"));
    assert!(!body.has_mut_reborrow("other"));
    assert!(body.has_mut_local_binding("state"));
    assert!(!body.has_mut_local_binding("r"));
    assert!(body.has_disjoint_mut_slice_pattern("state", 2));
    assert!(!body.has_disjoint_mut_slice_pattern("other", 2));
    assert!(body.has_string_literal("SessionSecret([REDACTED])"));

    // 3) Negative literal-spoof check for "...", r#"..."#, c"..."
    let tokens_payload = concat!(
        "? 13 [10, 20, 30, 40] << 1 >> 4 size_of::<ShardCounter>() ",
        "chunks_exact(8) as_chunks::<8>() [u8; 8] x[0] x[7] &mut *r ",
        "let mut state = 1; let [a, b] = &mut state;"
    );
    for lit in [
        format!("\"{tokens_payload}\""),
        format!("r#\"{tokens_payload}\"#"),
        format!("c\"{tokens_payload}\""),
    ] {
        let spoof = format!("fn spoof() {{ let _d = {lit}; }}");
        let parsed = ParsedSource::parse(&spoof).unwrap();
        let b = parsed.fn_body("spoof").unwrap();
        assert!(!b.has_try_operator());
        assert!(!b.has_int_literal(13));
        assert!(!b.has_int_array_literal(&[10, 20, 30, 40]));
        assert!(!b.has_shift_by_const("<<", 1));
        assert!(!b.has_shift_by_const(">>", 4));
        assert!(!b.contains_method_or_path_call("size_of"));
        assert!(!b.has_call_with_type_arg("size_of", "ShardCounter"));
        assert!(!b.has_call_with_int_arg("chunks_exact", 8));
        assert!(!b.has_call_with_const_int_generic("as_chunks", 8));
        assert!(!b.has_array_type_len("u8", 8));
        assert!(!b.has_array_len_const(8));
        assert!(!b.has_index_expr());
        assert!(!b.has_index_by_int(0));
        assert!(!b.has_mut_reborrow("r"));
        assert!(!b.has_mut_local_binding("state"));
        assert!(!b.has_disjoint_mut_slice_pattern("state", 2));
    }
}

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for path in paths {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn test_drill_suite_default_verifier_audit_and_workspace_scan() {
    // 1) Verify DrillSuite automatically rejects unsealed *Verifier and forbidden secret derives by default
    let temp = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_verifier_audit_default");
    let drills_dir = temp.path();

    fs::write(
        drills_dir.join("unsealed_verifier.rs"),
        "pub trait CustomVerifier { fn ok(&self) -> bool; }\nfn main() {}\n",
    )
    .unwrap();
    fs::write(
        drills_dir.join("secret_derive.rs"),
        "#[derive(Clone)]\nstruct KeyHolder { secret: [u8; 32] }\nfn main() { let _ = KeyHolder { secret: [0; 32] }; }\n",
    )
    .unwrap();

    let failures = DrillSuite::new("audit_default", drills_dir)
        .with_drills_dir(drills_dir)
        .binary_drills(&["unsealed_verifier.rs", "secret_derive.rs"])
        .run_collecting_errors();

    assert_eq!(
        failures.len(),
        2,
        "DrillSuite must reject both unsealed verifier and forbidden secret derive by default: {failures:?}"
    );
    assert!(
        failures
            .iter()
            .any(|m| m.contains("unsealed_verifier.rs") && m.contains("CustomVerifier")),
        "expected CustomVerifier finding, got: {failures:?}"
    );
    assert!(
        failures
            .iter()
            .any(|m| m.contains("secret_derive.rs") && m.contains("KeyHolder")),
        "expected KeyHolder finding, got: {failures:?}"
    );

    // 2) Automated workspace audit: scan all exercises/*/src/**/*.rs with audit_parsed_verifiers
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let exercises_dir = manifest_dir
        .parent()
        .expect("ex-guard-kit must live directly under exercises/");

    let mut crate_dirs: Vec<PathBuf> = fs::read_dir(exercises_dir)
        .expect("read exercises/ dir")
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("ex-"))
        })
        .collect();
    crate_dirs.sort();
    assert!(
        crate_dirs.len() >= 12,
        "expected at least 12 exercise crates under exercises/, found {}",
        crate_dirs.len()
    );

    let mut scanned_files = 0usize;
    let mut violations = Vec::new();
    for crate_dir in &crate_dirs {
        let src_dir = crate_dir.join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let mut rs_files = Vec::new();
        collect_rs_files(&src_dir, &mut rs_files);
        for rs_file in rs_files {
            let raw = fs::read_to_string(&rs_file)
                .unwrap_or_else(|e| panic!("failed reading {}: {e}", rs_file.display()));
            let parsed = ParsedSource::parse(&raw)
                .unwrap_or_else(|e| panic!("failed parsing {}: {e}", rs_file.display()));
            let findings = audit_parsed_verifiers(&parsed);
            for finding in findings {
                violations.push(format!(
                    "{}: [{:?}] {} — {}",
                    rs_file.display(),
                    finding.kind,
                    finding.item_name,
                    finding.detail
                ));
            }
            scanned_files += 1;
        }
    }

    assert!(
        scanned_files >= 12,
        "expected to audit at least 12 source files, scanned {scanned_files}"
    );
    assert!(
        violations.is_empty(),
        "workspace audit_parsed_verifiers found violations:\n{}",
        violations.join("\n")
    );
}

fn test_single_pass_parse_sealed_mod_and_hardened_contracts() {
    // 1) التحقق من التحليل الأحادي (Single-Pass Parse) عبر ParsedSource::__parse_call_count()
    let scratch = ex_guard_kit::drills::TempDirGuard::new("ex_guard_kit_single_pass");
    let drills_dir = scratch.path().join("drills");
    fs::create_dir_all(&drills_dir).unwrap();

    let single_pass_src = r#"
unsafe fn read_word(ptr: *const u32) -> u32 {
    // SAFETY: المؤشر صالح ومُحاذى لـ u32.
    unsafe { core::ptr::read_volatile(ptr) }
}

fn main() {
    let val = 42u32;
    // SAFETY: &raw const val مؤشر صالح ومُحاذى.
    assert_eq!(unsafe { read_word(&raw const val) }, 42);
}
"#;
    fs::write(drills_dir.join("single_pass.rs"), single_pass_src).unwrap();

    let contract = DrillContract::new("single_pass.rs")
        .require_unsafe_fn("read_word")
        .require_call_in_unsafe_block("read_word", "read_volatile")
        .require_unsafe_safety_comments();

    let before = ParsedSource::__parse_call_count();
    let failures = DrillSuite::new("single_pass_parse_suite", scratch.path())
        .with_drills_dir(&drills_dir)
        .add_binary_contract(contract)
        .with_parsed_guard(|_, _, parsed| {
            if parsed.fn_body("read_word").is_none() {
                return Err("missing read_word".to_string());
            }
            Ok(())
        })
        .run_collecting_errors();
    let after = ParsedSource::__parse_call_count();

    assert!(
        failures.is_empty(),
        "single-pass drill must pass cleanly, got: {failures:?}"
    );
    assert_eq!(
        after - before,
        1,
        "DrillSuite must invoke syn::parse_file exactly once per drill file (delta = {})",
        after - before
    );

    // 2) private `mod sealed` و qualified supertrait في has_trait_with_supertrait و sealed_typestate
    let valid_sealed_variants = [
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: self::sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        pub trait State: crate::sealed::Sealed {}
        "#,
        r#"
        mod sealed { pub trait Sealed {} }
        use sealed::Sealed;
        pub trait State: Sealed {}
        "#,
    ];
    for src in valid_sealed_variants {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            p.has_private_mod_with_pub_trait("sealed", "Sealed"),
            "valid private mod sealed must pass: {src}"
        );
        assert!(
            p.has_trait_with_supertrait("State", "sealed::Sealed"),
            "qualified supertrait must match: {src}"
        );
    }

    for bad_mod_src in [
        "pub mod sealed { pub trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "pub(crate) mod sealed { pub trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "mod sealed { trait Sealed {} }\npub trait State: sealed::Sealed {}",
        "pub trait State {}",
    ] {
        let p = ParsedSource::parse(bad_mod_src).unwrap();
        assert!(
            !p.has_private_mod_with_pub_trait("sealed", "Sealed"),
            "public or non-pub-trait mod sealed must be rejected: {bad_mod_src}"
        );
    }

    let ts_contract = DrillContract::new("typestate_drill.rs").sealed_typestate(
        &["Init", "Ready"],
        Some(("Phase", "sealed::Sealed")),
        "Machine",
        &["id", "_state"],
        true,
    );
    let ts_valid = r#"
mod machine {
    mod sealed { pub trait Sealed {} }
    pub struct Init(());
    pub struct Ready(());
    impl sealed::Sealed for Init {}
    impl sealed::Sealed for Ready {}
    pub trait Phase: sealed::Sealed {}
    impl Phase for Init {}
    impl Phase for Ready {}
    pub struct Machine<S: Phase> { id: u64, _state: core::marker::PhantomData<S> }
}
"#;
    assert!(
        ts_contract.verify(ts_valid).is_ok(),
        "valid sealed_typestate must pass: {:?}",
        ts_contract.verify(ts_valid)
    );
    ts_contract.assert_rejects_bypasses(&[
        (
            "pub mod sealed bypass",
            &ts_valid.replace("mod sealed {", "pub mod sealed {"),
        ),
        (
            "pub(crate) mod sealed bypass",
            &ts_valid.replace("mod sealed {", "pub(crate) mod sealed {"),
        ),
        (
            "flattened struct bypass",
            r#"
mod sealed { pub trait Sealed {} }
pub struct Init(());
pub struct Ready(());
impl sealed::Sealed for Init {}
impl sealed::Sealed for Ready {}
pub trait Phase: sealed::Sealed {}
impl Phase for Init {}
impl Phase for Ready {}
pub struct Machine<S: Phase> { id: u64, _state: core::marker::PhantomData<S> }
"#,
        ),
    ]);

    // 3) تجاهل الماكروز المدمجة غير المنفِّذة (stringify!/concat!/env!)
    let stringify_macro_src = r#"
macro_rules! fake_metric {
    ($v:expr) => {
        let _ = stringify!($crate::render_metric($v));
    };
}

unsafe fn spoof_call(ptr: *const u32) -> u32 {
    let _ = stringify!(core::ptr::read_volatile(ptr));
    let _ = concat!("read_volatile", "(ptr)");
    unsafe {
        let _ = stringify!(ptr.read_volatile());
    }
    0
}
"#;
    let p_str = ParsedSource::parse(stringify_macro_src).unwrap();
    assert!(
        !p_str.macro_rules_contains_tokens("fake_metric", &["$", "crate", "::", "render_metric"]),
        "stringify!($crate::render_metric) must NOT satisfy macro_rules_contains_tokens"
    );
    assert!(
        p_str.macro_rules_contains_tokens("fake_metric", &["stringify", "!"]),
        "matching stringify! itself must still succeed"
    );
    let spoof_body = p_str.fn_body("spoof_call").unwrap();
    assert_eq!(
        spoof_body.count_calls("read_volatile"),
        0,
        "stringify!/concat! must not count as read_volatile calls"
    );
    assert!(
        !spoof_body.contains_call_in_unsafe_block("read_volatile"),
        "stringify! inside unsafe block must not satisfy contains_call_in_unsafe_block"
    );

    // 4) DrillContract::require_call_in_unsafe_block يرفض unsafe {} الوهمي
    let unsafe_contract = DrillContract::new("mmio.rs")
        .require_unsafe_fn("mmio_read")
        .require_call_in_unsafe_block("mmio_read", "read_volatile");
    let valid_mmio = r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: العنوان صالح ومُحاذى.
    unsafe { core::ptr::read_volatile(addr) }
}
"#;
    assert!(unsafe_contract.verify(valid_mmio).is_ok());
    unsafe_contract.assert_rejects_bypasses(&[
        (
            "decoy empty unsafe block",
            r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: كتلة فارغة.
    unsafe {}
    core::ptr::read_volatile(addr)
}
"#,
        ),
        (
            "stringify inside unsafe block",
            r#"
unsafe fn mmio_read(addr: *const u32) -> u32 {
    // SAFETY: نص فقط.
    unsafe { let _ = stringify!(core::ptr::read_volatile(addr)); }
    0
}
"#,
        ),
    ]);

    // 5) الدوال الدلالية الجديدة: has_where_self_sized و has_trait_impl_with_type_arg
    //    و has_any_mut_reborrow و has_disjoint_mut_slice_pattern و has_non_wildcard_slice_split
    let sized_src = r#"
trait Factory {
    fn from_env() -> Self where Self: core::marker::Sized { todo!() }
    fn from_std() -> Self where Self: std::marker::Sized { todo!() }
    fn from_bare() -> Self where Self: Sized { todo!() }
    fn no_sized(&self) {}
}
"#;
    let p_sized = ParsedSource::parse(sized_src).unwrap();
    assert!(p_sized.fn_body("from_env").unwrap().has_where_self_sized());
    assert!(p_sized.fn_body("from_std").unwrap().has_where_self_sized());
    assert!(p_sized.fn_body("from_bare").unwrap().has_where_self_sized());
    assert!(!p_sized.fn_body("no_sized").unwrap().has_where_self_sized());

    let from_src = r#"
impl From<std::num::ParseIntError> for PortError {
    fn from(_: std::num::ParseIntError) -> Self { todo!() }
}
impl From<String> for OtherError {
    fn from(_: String) -> Self { todo!() }
}
"#;
    let p_from = ParsedSource::parse(from_src).unwrap();
    assert!(p_from.has_trait_impl_with_type_arg("From", "ParseIntError", "PortError"));
    assert!(!p_from.has_trait_impl_with_type_arg("From", "String", "PortError"));
    assert!(!p_from.has_trait_impl_with_type_arg("From", "ParseIntError", "OtherError"));

    let reborrow_src = r#"
fn renamed_reborrow(log_ref: &mut String) {
    let sub: &mut String = &mut *log_ref;
    sub.push('a');
}
fn shared_only(log_ref: &mut String) {
    let _sub: &String = &*log_ref;
}
"#;
    let p_reb = ParsedSource::parse(reborrow_src).unwrap();
    assert!(
        p_reb
            .fn_body("renamed_reborrow")
            .unwrap()
            .has_any_mut_reborrow()
    );
    assert!(!p_reb.fn_body("shared_only").unwrap().has_any_mut_reborrow());

    let slice_src = r#"
fn ref_mut_pattern(scores: &mut [u32]) {
    if let [ref mut a, ref mut b, ..] = scores {
        *a += *b;
    }
}
fn valid_split(scores: &mut [u32]) {
    let (left, right) = scores.split_at_mut(1);
    left[0] += right[0];
}
fn valid_split_first(scores: &mut [u32]) {
    let Some((first, rest)) = scores.split_first_mut() else { return; };
    *first += rest[0];
}
fn discarded_split(scores: &mut [u32]) {
    let _ = scores.split_at_mut(0);
}
fn wildcard_tuple_split(scores: &mut [u32]) {
    let (_, _) = scores.split_at_mut(0);
}
fn bare_stmt_split(scores: &mut [u32]) {
    scores.split_at_mut(0);
}
"#;
    let p_slice = ParsedSource::parse(slice_src).unwrap();
    assert!(
        p_slice
            .fn_body("ref_mut_pattern")
            .unwrap()
            .has_disjoint_mut_slice_pattern("scores", 2)
    );
    let split_apis = &["split_at_mut", "split_first_mut", "get_disjoint_mut"];
    assert!(
        p_slice
            .fn_body("valid_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        p_slice
            .fn_body("valid_split_first")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("discarded_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("wildcard_tuple_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
    assert!(
        !p_slice
            .fn_body("bare_stmt_split")
            .unwrap()
            .has_non_wildcard_slice_split(split_apis)
    );
}

fn test_branchless_select_allowlist_and_depth_independent_taint() {
    // 1) Strict branchless integer allowlist for ct_select
    let select_bypasses = [
        (
            "unsafe ptr add",
            "let pair = [b, a]; unsafe { *pair.as_ptr().add((choice & 1) as usize) }",
        ),
        (
            "select_unpredictable",
            "core::hint::select_unpredictable((choice & 1) != 0, a, b)",
        ),
        (
            "tuple destructure",
            "let (x, y) = (a, b); let m = 0u8.wrapping_sub(std::hint::black_box(choice & 1)); (x & m) | (y & !m)",
        ),
        ("let else", "let 1 = choice else { return b; }; a"),
        ("closure", "(|x, y| x | y)(a, b)"),
        (
            "comparison eq",
            "let m = 0u8.wrapping_sub((choice == 1) as u8); (a & m) | (b & !m)",
        ),
        ("division", "let m = choice / 1; (a & m) | (b & !m)"),
        ("helper call", "helper(choice, a, b)"),
        ("macro call", "dbg!(a)"),
    ];
    for (label, body_expr) in select_bypasses {
        let src = format!("fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{ {body_expr} }}");
        let parsed = ParsedSource::parse(&src).expect("valid bypass sample");
        let body = parsed.fn_body("ct_select").unwrap();
        assert!(
            !body.is_branchless_integer_select(),
            "is_branchless_integer_select must reject `{label}`"
        );
    }

    let select_valid_samples = [
        "let mask = 0u8.wrapping_sub(std::hint::black_box(choice & 1)); (a & mask) | (b & !mask)",
        "let mask = -(std::hint::black_box(choice & 1) as i8) as u8; b ^ (mask & (a ^ b))",
        "let mask = u8::wrapping_neg(core::hint::black_box(choice & 1)); u8::bitor(a & mask, b & !mask)",
    ];
    for sample in select_valid_samples {
        let src = format!("fn ct_select(choice: u8, a: u8, b: u8) -> u8 {{ {sample} }}");
        let parsed = ParsedSource::parse(&src).unwrap();
        let body = parsed.fn_body("ct_select").unwrap();
        assert!(
            body.is_branchless_integer_select()
                && body.has_call_with_tainted_param_arg(&["black_box"]),
            "valid branchless ct_select must pass: {sample}"
        );
    }

    // Decoy black_box(0u8) must be rejected by has_call_with_tainted_param_arg
    let decoy_bb = ParsedSource::parse(
        r#"
        fn ct_select(choice: u8, a: u8, b: u8) -> u8 {
            let _ = std::hint::black_box(0u8);
            let mask = 0u8.wrapping_sub(choice & 1);
            (a & mask) | (b & !mask)
        }
        "#,
    )
    .unwrap();
    assert!(
        !decoy_bb
            .fn_body("ct_select")
            .unwrap()
            .has_call_with_tainted_param_arg(&["black_box"]),
        "decoy black_box(0u8) must not satisfy has_call_with_tainted_param_arg"
    );

    // 2) Depth-independent TaintAnalyzer & new bypass vectors
    let taint_bypasses = [
        (
            "top-level if on secret xor",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let d = a[0] ^ b[0];
                if d != 0 { return false; }
                true
            }
            "#,
        ),
        (
            "top-level match on secret",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                match a[0] ^ b[0] { 0 => true, _ => false }
            }
            "#,
        ),
        (
            "top-level let else on secret",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let 0 = (a[0] ^ b[0]) else { return false; };
                true
            }
            "#,
        ),
        (
            "secret-indexed lookup table",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let tbl = [0u8; 256];
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    diff |= tbl[(x ^ y) as usize];
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "secret-bounded for range",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let mut diff = 0u8;
                for _ in 0..(a[0] ^ b[0]) {
                    diff |= 1;
                }
                std::hint::black_box(diff) == 0
            }
            "#,
        ),
        (
            "try operator ? inside loop",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> Option<bool> {
                let mut diff = 0u8;
                for (&x, &y) in a.iter().zip(b.iter()) {
                    let v = (x ^ y).checked_sub(0)?;
                    diff |= v;
                }
                Some(std::hint::black_box(diff) == 0)
            }
            "#,
        ),
        (
            "local closure bypass",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = |x: &[u8], y: &[u8]| x == y;
                cmp(a, b)
            }
            "#,
        ),
        (
            "IIFE closure bypass",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                (|x: &[u8], y: &[u8]| x == y)(a, b)
            }
            "#,
        ),
        (
            "slice contains",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.contains(&b[0]) }"#,
        ),
        (
            "slice binary_search",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.binary_search(&b[0]).is_ok() }"#,
        ),
        (
            "slice partition_point",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a.partition_point(|&x| x < b[0]) == 0 }"#,
        ),
        (
            "ord min/max/clamp",
            r#"fn ct_eq(a: &[u8], b: &[u8]) -> bool { a[0].min(b[0]) == 0 }"#,
        ),
        (
            "field recursion on tainted struct",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let w = Wrapper { inner: a };
                w.inner == b
            }
            "#,
        ),
        (
            "nested impl helper inside fn",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                struct H;
                impl H { fn run(x: &[u8], y: &[u8]) -> bool { x == y } }
                H::run(a, b)
            }
            "#,
        ),
        (
            "same-file transitive helper",
            r#"
            fn leaf(x: &[u8], y: &[u8]) -> bool { x == y }
            fn mid(x: &[u8], y: &[u8]) -> bool { leaf(x, y) }
            fn ct_eq(a: &[u8], b: &[u8]) -> bool { mid(a, b) }
            "#,
        ),
    ];
    for (label, src) in taint_bypasses {
        let parsed = ParsedSource::parse(src).expect("valid taint bypass sample");
        let body = parsed.fn_body("ct_eq").unwrap();
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "depth-independent / helper-aware taint analyzer must reject `{label}`"
        );
    }

    // LoopEarlyExitFinder must also flag `?` inside loops
    let try_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> Option<bool> {
            for (&x, &y) in a.iter().zip(b.iter()) {
                let _ = Some(x ^ y)?;
            }
            Some(true)
        }
        "#,
    )
    .unwrap();
    assert!(
        try_loop.fn_body("ct_eq").unwrap().has_loop_early_exit(),
        "has_loop_early_exit must detect `?` inside loops"
    );

    // Cycle-safe helper traversal on mutually recursive helpers must terminate cleanly
    let cyclic = ParsedSource::parse(
        r#"
        fn ping(x: &[u8], y: &[u8]) -> bool { pong(x, y) }
        fn pong(x: &[u8], y: &[u8]) -> bool { ping(x, y) }
        fn ct_eq(a: &[u8], b: &[u8]) -> bool { ping(a, b) }
        "#,
    )
    .unwrap();
    assert!(
        !cyclic.fn_params_have_short_circuit_with_helpers(&cyclic.fn_body("ct_eq").unwrap(), &[]),
        "mutually recursive helpers without short-circuit must terminate cleanly"
    );

    // Idiomatic Rust 2024 passing patterns: is_empty() + u8::bitor + BitOr::bitor
    let idiomatic = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            if a.is_empty() { return true; }
            let diff = a.iter().zip(b.iter()).map(|(&x, &y)| x ^ y).fold(0u8, u8::bitor);
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .unwrap();
    let idiomatic_body = idiomatic.fn_body("ct_eq").unwrap();
    assert!(
        !idiomatic.fn_params_have_short_circuit_with_helpers(&idiomatic_body, &[])
            && idiomatic_body.has_bitwise_op_or_trait_fn("^")
            && idiomatic_body.has_bitwise_op_or_trait_fn("|")
            && idiomatic_body.has_call_with_tainted_param_arg(&["black_box"]),
        "idiomatic ct_eq with is_empty() and u8::bitor must pass"
    );
}

fn test_fail_closed_drill_suite_recursive_cfg_and_verifier_audit_hardening() {
    // 1) Recursive cfg(...) combinators
    let cfg_test_stripped_cases = [
        "#[cfg(any(test))] fn helper_only_in_test() {}",
        "#[cfg(all(any(test)))] fn helper_only_in_test() {}",
        "#[cfg(not(not(test)))] fn helper_only_in_test() {}",
    ];
    for src in cfg_test_stripped_cases {
        let parsed = ParsedSource::parse(src).expect("valid cfg(test)-equivalent item");
        assert!(
            parsed.fn_body("helper_only_in_test").is_none(),
            "cfg(test)-equivalent item must be stripped: {src}"
        );
    }

    let cfg_not_test_rejected_cases = [
        "#[cfg(not(any(test)))] fn prod_only() {}",
        "#[cfg(not(any(test, unix)))] fn prod_only() {}",
        "#[cfg(not(all(test)))] fn prod_only() {}",
        "#[cfg(not(not(not(test))))] fn prod_only() {}",
    ];
    for src in cfg_not_test_rejected_cases {
        assert!(
            ParsedSource::parse(src).is_err(),
            "cfg(not(test))-equivalent combinator must be rejected: {src}"
        );
    }

    // Legitimate loom shim `cfg(not(all(loom, test)))` must remain allowed
    let loom_shim = ParsedSource::parse("#[cfg(not(all(loom, test)))] fn std_shim() {}").unwrap();
    assert!(loom_shim.fn_body("std_shim").is_some());

    // 2) unique_method_body
    let dup_method_src = ParsedSource::parse(
        r#"
        struct S;
        impl S { fn run(&self) {} }
        impl S { fn run(&self) {} }
        "#,
    )
    .unwrap();
    assert!(
        dup_method_src
            .unique_method_body("test.rs", "S", "run")
            .is_err()
    );
    assert!(
        dup_method_src
            .unique_method_body("test.rs", "S", "missing")
            .is_err()
    );

    let unique_method_src = ParsedSource::parse(
        r#"
        struct S;
        impl S { fn run(&self) {} }
        "#,
    )
    .unwrap();
    assert!(
        unique_method_src
            .unique_method_body("test.rs", "S", "run")
            .is_ok()
    );

    // 3) verifier_audit: alias-aware derives + private sealed mod enforcement
    let aliased_derive_src = r#"
        use std::fmt::Debug as Dbg;
        #[derive(Dbg)]
        pub struct LeakyVerifier {
            secret_key: Vec<u8>,
        }
    "#;
    let alias_findings = audit_verifier_sealing(aliased_derive_src).unwrap();
    assert!(
        alias_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::ForbiddenSecretDerive),
        "aliased #[derive(Dbg)] on raw secret struct must be flagged"
    );

    let unsealed_mod_cases = [
        (
            "pub mod sealed",
            r#"
            pub mod sealed { pub trait Sealed {} }
            pub trait TokenVerifier: sealed::Sealed {}
            "#,
        ),
        (
            "pub(crate) mod sealed",
            r#"
            pub(crate) mod sealed { pub trait Sealed {} }
            pub trait TokenVerifier: sealed::Sealed {}
            "#,
        ),
        (
            "bare top-level pub trait Sealed",
            r#"
            pub trait Sealed {}
            pub trait TokenVerifier: Sealed {}
            "#,
        ),
    ];
    for (label, src) in unsealed_mod_cases {
        let findings = audit_verifier_sealing(src).unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
            "verifier_audit must reject `{label}`"
        );
    }

    let valid_bare_sealed = r#"
        mod sealed { pub trait Sealed {} }
        use sealed::Sealed;
        pub trait TokenVerifier: Sealed {}
    "#;
    assert!(
        audit_verifier_sealing(valid_bare_sealed)
            .unwrap()
            .is_empty(),
        "private mod sealed + use sealed::Sealed must pass verifier_audit"
    );

    // 4) DrillSuite fails closed on #[cfg(not(test))] even without contracts or parsed_guard
    let tmp_root =
        std::env::temp_dir().join(format!("ex_guard_kit_fail_closed_{}", std::process::id()));
    let drills_dir = tmp_root.join("drills");
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&drills_dir).unwrap();
    fs::write(
        drills_dir.join("01_cfg_not_test.rs"),
        "#[cfg(not(test))] fn sneaky() {}\nfn main() { #[cfg(not(test))] sneaky(); }\n",
    )
    .unwrap();

    let strict_errs = DrillSuite::new("fail_closed_strict", &tmp_root)
        .add_binary("01_cfg_not_test.rs")
        .run_collecting_errors();
    assert!(
        !strict_errs.is_empty(),
        "DrillSuite must fail closed on #[cfg(not(test))] even without contracts/parsed_guard"
    );

    let opted_in_errs = DrillSuite::new("fail_closed_opt_in", &tmp_root)
        .allow_cfg_not_test_drills()
        .add_binary("01_cfg_not_test.rs")
        .run_collecting_errors();
    assert!(
        opted_in_errs.is_empty(),
        "DrillSuite with allow_cfg_not_test_drills() must allow #[cfg(not(test))]: {opted_in_errs:?}"
    );

    let _ = fs::remove_dir_all(&tmp_root);
}

fn test_ex_guard_audit_cli_json_and_inline_cfg_test_regression() {
    use std::process::Command;

    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let tmp_root =
        std::env::temp_dir().join(format!("ex_guard_audit_cli_test_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_root);
    fs::create_dir_all(&tmp_root).unwrap();

    // 1) Inline #[cfg(test)] block followed by production undocumented unsafe + unsealed FakeVerifier
    let bad_file = tmp_root.join("bad.rs");
    let bad_src = "\
#[cfg(test)]
mod tests {
    pub fn test_only_unsafe(p: *const u8) -> u8 {
        unsafe { *p }
    }
    pub trait TestOnlyVerifier {
        fn ok(&self) -> bool;
    }
}

pub unsafe fn prod_after_cfg_test(p: *const u8) -> u8 {
    unsafe { *p }
}

pub trait FakeVerifier {
    fn verify(&self) -> bool;
}

#[derive(Debug, Clone)]
pub struct BadSecretHolder {
    secret_key: [u8; 32],
}
";
    fs::write(&bad_file, bad_src).unwrap();

    let output = Command::new(bin)
        .arg("--mode")
        .arg("all")
        .arg("--root")
        .arg(&tmp_root)
        .arg(&bad_file)
        .output()
        .expect("ex-guard-audit must execute");

    assert!(
        !output.status.success(),
        "ex-guard-audit must exit non-zero on findings"
    );
    let stdout = String::from_utf8(output.stdout).expect("valid utf-8 json");
    assert!(
        stdout.contains("\"schema_version\":1"),
        "expected schema_version in JSON: {stdout}"
    );
    assert!(
        stdout.contains("\"files_audited\":1"),
        "expected files_audited=1 in JSON: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":4,\"kind\":\"missing_safety_comment\""),
        "must report undocumented unsafe block inside #[cfg(test)] at line 4: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":12,\"kind\":\"missing_safety_comment\""),
        "must report undocumented unsafe block after inline #[cfg(test)] at line 12: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":15,\"kind\":\"unsealed_verifier_trait\",\"item_name\":\"FakeVerifier\""),
        "must report unsealed FakeVerifier after inline #[cfg(test)] at line 15: {stdout}"
    );
    assert!(
        stdout.contains("\"file\":\"bad.rs\",\"line\":20,\"kind\":\"forbidden_secret_derive\",\"item_name\":\"BadSecretHolder\",\"forbidden_derives\":[\"Clone\",\"Debug\"]"),
        "must report forbidden_secret_derive for BadSecretHolder at line 20: {stdout}"
    );
    assert!(
        !stdout.contains("TestOnlyVerifier"),
        "AST-level #[cfg(test)] stripping must exclude TestOnlyVerifier: {stdout}"
    );

    // 2) Clean file must exit 0 with empty findings
    let clean_file = tmp_root.join("clean.rs");
    let clean_src = "\
mod sealed {
    pub trait Sealed {}
}

pub trait GoodVerifier: sealed::Sealed {
    fn verify(&self) -> bool;
}

pub unsafe fn documented(p: *const u8) -> u8 {
    // SAFETY: caller guarantees pointer validity.
    unsafe { *p }
}
";
    fs::write(&clean_file, clean_src).unwrap();

    let ok_output = Command::new(bin)
        .arg("--mode")
        .arg("all")
        .arg("--root")
        .arg(&tmp_root)
        .arg(&clean_file)
        .output()
        .expect("ex-guard-audit must execute on clean file");
    assert!(
        ok_output.status.success(),
        "ex-guard-audit must exit 0 on clean file: {}",
        String::from_utf8_lossy(&ok_output.stdout)
    );
    let ok_stdout = String::from_utf8(ok_output.stdout).expect("valid utf-8 json");
    assert_eq!(
        ok_stdout.trim(),
        "{\"schema_version\":1,\"files_audited\":1,\"findings\":[]}",
        "deterministic JSON output expected for clean file"
    );

    let _ = fs::remove_dir_all(&tmp_root);
}

fn test_non_exhaustive_newtype_privacy_and_streaming_budget_guards() {
    use ex_guard_kit::{
        ProgressTrackingWriter, StreamingBudgetReader, StreamingProgress, StreamingViolation,
    };
    use std::io::{self, BufRead, Read, Write};

    // 1) #[non_exhaustive] AST guard (positive, negative, spoofs, decoys)
    let valid_ne = r#"
#[non_exhaustive]
#[derive(Debug)]
pub enum ApiError {
    NotFound,
}

pub mod nested {
    #[non_exhaustive]
    pub struct Config {
        pub retries: u32,
    }
}
"#;
    let parsed = ParsedSource::parse(valid_ne).expect("valid non_exhaustive source");
    assert!(parsed.type_has_non_exhaustive("ApiError"));
    assert!(parsed.type_has_non_exhaustive("Config"));
    assert!(!parsed.type_has_non_exhaustive("MissingType"));
    assert!(
        parsed
            .assert_non_exhaustive("sample.rs", &["ApiError", "Config"])
            .is_ok()
    );

    let ne_contract = DrillContract::new("ne.rs")
        .require_non_exhaustive("ApiError")
        .require_non_exhaustive("Config");
    assert!(ne_contract.verify(valid_ne).is_ok());

    let ne_bypasses = [
        (
            "removed #[non_exhaustive]",
            "pub enum ApiError { NotFound } pub struct Config { pub retries: u32 }",
        ),
        (
            "commented out #[non_exhaustive]",
            "// #[non_exhaustive]\npub enum ApiError { NotFound } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
        (
            "string literal spoof",
            "const S: &str = \"#[non_exhaustive]\"; pub enum ApiError { NotFound } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
        (
            "cfg_attr(any(), non_exhaustive) spoof",
            "#[cfg_attr(any(), non_exhaustive)] pub enum ApiError { NotFound } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
        (
            "decoy duplicate without #[non_exhaustive]",
            "#[non_exhaustive] pub enum ApiError { NotFound } mod decoy { pub enum ApiError { Bad } } #[non_exhaustive] pub struct Config { pub retries: u32 }",
        ),
    ];
    ne_contract.assert_rejects_bypasses(&ne_bypasses);

    // 2) Newtype field privacy AST guard
    let valid_newtype = r#"
pub mod tenant_registry {
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct TenantId(String);
}
"#;
    let parsed_nt = ParsedSource::parse(valid_newtype).expect("valid newtype");
    assert!(parsed_nt.newtype_field_is_private("TenantId"));
    assert!(
        parsed_nt
            .assert_newtype_private("lib.rs", "TenantId")
            .is_ok()
    );

    let nt_contract = DrillContract::new("nt.rs").require_newtype_private("TenantId");
    assert!(nt_contract.verify(valid_newtype).is_ok());
    nt_contract.assert_rejects_bypasses(&[
        ("pub inner field", "pub struct TenantId(pub String);"),
        (
            "pub(crate) inner field",
            "pub struct TenantId(pub(crate) String);",
        ),
        (
            "pub(super) inner field",
            "mod m { pub struct TenantId(pub(super) String); }",
        ),
        ("multi-field tuple", "pub struct TenantId(String, u32);"),
        ("named struct", "pub struct TenantId { inner: String }"),
        ("unit struct", "pub struct TenantId;"),
        (
            "decoy duplicate with pub field",
            "mod a { pub struct TenantId(String); } mod b { pub struct TenantId(pub String); }",
        ),
    ]);

    // 3) StreamingBudgetReader: compliant O(1) streaming passes
    let progress = StreamingProgress::new();
    let mut reader = StreamingBudgetReader::from_record_generator(400, 128, |i| {
        format!("ALERT: record-{i:04}-payload-0123456789abcdef\n")
    })
    .with_max_lead_bytes(1024, progress.clone());
    let mut writer = ProgressTrackingWriter::new(Vec::<u8>::new(), progress);

    let mut line = String::new();
    let mut count = 0usize;
    loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("streaming read_line ok");
        if n == 0 {
            break;
        }
        writer.write_all(line.as_bytes()).expect("write ok");
        count += 1;
    }
    writer.flush().expect("flush ok");
    assert_eq!(count, 400);
    assert!(writer.is_flushed());
    assert!(reader.check_streaming_compliant().is_ok());
    let stats = reader.stats();
    assert!(stats.total_bytes_read > 10_000);
    assert!(stats.peak_lead_bytes <= 1024);
    assert!(!stats.read_to_end_called);

    // 4) StreamingBudgetReader: read_to_string fails
    let mut reader_rts = StreamingBudgetReader::from_bytes(b"ALERT: one\nALERT: two\n", 64);
    let mut all = String::new();
    assert!(reader_rts.read_to_string(&mut all).is_err());
    assert_eq!(
        reader_rts.stats().violation,
        Some(StreamingViolation::ReadToEndCalled {
            method: "read_to_string"
        })
    );
    assert!(reader_rts.check_streaming_compliant().is_err());

    // 5) StreamingBudgetReader: read_to_end fails
    let mut reader_rte = StreamingBudgetReader::from_bytes(b"ALERT: one\n", 64);
    let mut raw = Vec::new();
    assert!(reader_rte.read_to_end(&mut raw).is_err());
    assert_eq!(
        reader_rte.stats().violation,
        Some(StreamingViolation::ReadToEndCalled {
            method: "read_to_end"
        })
    );
    assert!(reader_rte.check_streaming_compliant().is_err());

    // 6) StreamingBudgetReader: buffering all lines via lines().collect() before writing fails
    let bad_progress = StreamingProgress::new();
    let reader_collect = StreamingBudgetReader::from_record_generator(200, 128, |i| {
        format!("ALERT: record-{i:04}-payload-0123456789abcdef\n")
    })
    .with_max_lead_bytes(1024, bad_progress);
    let collected: io::Result<Vec<String>> = reader_collect.lines().collect();
    assert!(
        collected.is_err(),
        "collecting entire stream into Vec before producing output must exceed lead budget"
    );
}

fn test_kleene_cfg_and_polarity_cfg_attr_normalization() {
    // 1) Bypass class 1: #[cfg(not(test))] and De Morgan equivalents in ALL AST positions
    let cfg_not_test_bypasses = [
        (
            "free fn body block",
            "fn f() { #[cfg(not(test))] { work(); } }",
        ),
        ("free fn body expr", "fn f() { #[cfg(not(test))] work(); }"),
        (
            "free fn local stmt",
            "fn f() { #[cfg(not(test))] let _x = work(); }",
        ),
        (
            "free fn macro stmt",
            "fn f() { #[cfg(not(test))] println!(\"x\"); }",
        ),
        (
            "impl method body",
            "struct S; impl S { fn m(&self) { #[cfg(not(test))] { unsafe { core::hint::unreachable_unchecked() } } } }",
        ),
        (
            "trait default method body",
            "trait T { fn m(&self) { #[cfg(not(test))] { work(); } } }",
        ),
        (
            "nested block inside if",
            "fn f(b: bool) { if b { { #[cfg(not(test))] work(); } } }",
        ),
        (
            "match arm",
            "fn f(x: u8) -> u8 { match x { #[cfg(not(test))] 0 => 1, _ => 2 } }",
        ),
        (
            "named struct field",
            "struct S { #[cfg(not(test))] a: u8, b: u8 }",
        ),
        ("tuple struct field", "struct S(#[cfg(not(test))] u8, u8);"),
        ("enum variant", "enum E { #[cfg(not(test))] A, B }"),
        (
            "fn argument",
            "fn f(#[cfg(not(test))] x: u8, y: u8) { let _ = y; }",
        ),
        (
            "call argument expr",
            "fn f() { g(#[cfg(not(test))] 1, 2); }",
        ),
        (
            "Rust 2024 unsafe extern safe fn",
            r#"unsafe extern "C" { #[cfg(not(test))] safe fn ext_fn(); }"#,
        ),
        (
            "crate-level inner #![cfg(not(test))]",
            "#![cfg(not(test))]\nfn f() {}",
        ),
        (
            "De Morgan not(any(test))",
            "fn f() { #[cfg(not(any(test)))] { work(); } }",
        ),
        (
            "De Morgan not(any(test, unix))",
            "fn f() { #[cfg(not(any(test, unix)))] { work(); } }",
        ),
        (
            "De Morgan all(unix, not(test))",
            "fn f() { #[cfg(all(unix, not(test)))] { work(); } }",
        ),
        (
            "De Morgan not(all(test))",
            "fn f() { #[cfg(not(all(test)))] { work(); } }",
        ),
        (
            "triple negation not(not(not(test)))",
            "fn f() { #[cfg(not(not(not(test))))] { work(); } }",
        ),
    ];
    for (desc, src) in cfg_not_test_bypasses {
        assert!(
            ParsedSource::parse(src).is_err(),
            "ParsedSource::parse must reject cfg(not(test)) bypass ({desc}): {src}"
        );
    }

    assert!(
        ParsedBlock::parse("#[cfg(not(test))] { work(); }").is_err(),
        "ParsedBlock::parse must reject #[cfg(not(test))] inside block"
    );

    // Test-harness drill mode still permits #[cfg(not(test))]
    let harness_src = "fn f() { #[cfg(not(test))] { work(); } }";
    let harness_parsed = ParsedSource::parse_for_test_harness_drill(harness_src)
        .expect("parse_for_test_harness_drill must allow #[cfg(not(test))]");
    assert!(harness_parsed.fn_body("f").unwrap().contains_call("work"));

    // 2) Bypass class 2: Always-false Rust 2024 cfg predicates stripped everywhere
    let always_false_src = r#"
        #[cfg(false)]
        fn dead_fn_false() { secret_call(); }

        #[cfg(any())]
        fn dead_fn_any() { secret_call(); }

        #[cfg(not(all()))]
        fn dead_fn_not_all() { secret_call(); }

        #[cfg(not(true))]
        #[repr(C)]
        struct DeadStruct(u8);

        #[cfg(all(test, not(test)))]
        struct ContradictionStruct(u8);

        #[cfg(all(unix, false))]
        fn dead_fn_unix_false() { secret_call(); }

        #[cfg(any(false, not(all())))]
        fn dead_fn_nested() { secret_call(); }

        struct LiveStruct {
            #[cfg(false)]
            pub leaked: u8,
            #[cfg(any())]
            pub leaked2: u8,
            private_ok: u8,
        }

        enum LiveEnum {
            #[cfg(not(all()))]
            DeadVariant,
            RealVariant,
        }

        fn live_fn(#[cfg(false)] ghost_arg: u8, real_arg: u8) -> u8 {
            #[cfg(false)]
            {
                unsafe { core::ptr::read_volatile(0 as *const u8) };
                secret_call();
            }
            #[cfg(any())]
            secret_call();
            #[cfg(not(all()))]
            let _dead = secret_call();
            let _ = match real_arg {
                #[cfg(false)]
                _ => secret_call(),
                0 => 0,
                1..=255 => 1,
            };
            let _ = #[cfg(not(all()))] secret_call();
            real_arg
        }
    "#;
    let parsed_false = ParsedSource::parse(always_false_src)
        .expect("always-false cfg nodes must parse and be stripped");
    assert!(parsed_false.fn_body("dead_fn_false").is_none());
    assert!(parsed_false.fn_body("dead_fn_any").is_none());
    assert!(parsed_false.fn_body("dead_fn_not_all").is_none());
    assert!(parsed_false.fn_body("dead_fn_unix_false").is_none());
    assert!(parsed_false.fn_body("dead_fn_nested").is_none());
    assert!(!parsed_false.struct_has_repr("DeadStruct", "C"));
    assert!(!parsed_false.contains_ident("ContradictionStruct"));
    assert!(parsed_false.struct_all_fields_private("LiveStruct", &["private_ok"]));
    assert!(!parsed_false.enum_has_variants("LiveEnum", &["DeadVariant"]));
    assert!(parsed_false.enum_has_variants("LiveEnum", &["RealVariant"]));
    let live_body = parsed_false.fn_body("live_fn").expect("live_fn must exist");
    assert_eq!(live_body.param_names(), vec!["real_arg"]);
    assert!(!live_body.contains_call("secret_call"));
    assert!(!live_body.has_unsafe_block());
    assert!(!live_body.has_wildcard_match_arm());

    // Always-false nodes must also be stripped in parse_for_test_harness_drill
    let harness_false = ParsedSource::parse_for_test_harness_drill(
        "fn f() { #[cfg(not(all()))] { work(); } #[cfg(false)] { work(); } }",
    )
    .unwrap();
    assert!(!harness_false.fn_body("f").unwrap().contains_call("work"));

    // 3) Bypass class 3: Positive cfg_attr guards require MustHold
    let dead_positive_attrs = r#"
        #![cfg_attr(not(all()), no_std)]
        #![cfg_attr(any(), forbid(unsafe_code))]
        #![cfg_attr(not(test), deny(private_interfaces))]

        #[cfg_attr(not(all()), repr(C))]
        struct BadRepr1(u8);

        #[cfg_attr(any(), repr(transparent))]
        struct BadRepr2(u8);

        #[cfg_attr(false, repr(C))]
        struct BadRepr3(u8);

        #[cfg_attr(not(test), repr(C))]
        struct BadRepr4(u8);

        #[cfg_attr(not(test), derive(Debug))]
        struct BadDerive1(u8);

        #[cfg_attr(not(all()), derive(Debug))]
        struct BadDerive2(u8);

        #[cfg_attr(any(), derive(Debug))]
        struct BadDerive3(u8);

        #[cfg_attr(true, repr(C))]
        struct GoodRepr1(u8);

        #[cfg_attr(not(false), repr(transparent))]
        struct GoodRepr2(u8);

        #[cfg_attr(not(any()), derive(Debug))]
        struct GoodDerive(u8);
    "#;
    let p_pos = ParsedSource::parse(dead_positive_attrs).unwrap();
    assert!(!p_pos.has_inner_attr("#![no_std]"));
    assert!(!p_pos.has_inner_attr("#![forbid(unsafe_code)]"));
    assert!(!p_pos.has_inner_attr("#![deny(private_interfaces)]"));
    assert!(!p_pos.struct_has_repr("BadRepr1", "C"));
    assert!(!p_pos.struct_has_repr("BadRepr2", "transparent"));
    assert!(!p_pos.struct_has_repr("BadRepr3", "C"));
    assert!(!p_pos.struct_has_repr("BadRepr4", "C"));
    assert!(!p_pos.struct_has_derive("BadDerive1", "Debug"));
    assert!(!p_pos.struct_has_derive("BadDerive2", "Debug"));
    assert!(!p_pos.struct_has_derive("BadDerive3", "Debug"));
    assert!(p_pos.struct_has_repr("GoodRepr1", "C"));
    assert!(p_pos.struct_has_repr("GoodRepr2", "transparent"));
    assert!(p_pos.struct_has_derive("GoodDerive", "Debug"));

    let provable_inner = ParsedSource::parse("#![cfg_attr(true, no_std)]\nfn f() {}").unwrap();
    assert!(provable_inner.has_inner_attr("#![no_std]"));

    // 4) Bypass class 4: Negative guards trigger on MayHold including Rust 2024 cfg_attr(true, ...)
    let neg_evasions = [
        (
            "cfg_attr(true, allow(warnings))",
            "#[cfg_attr(true, allow(warnings))]\nfn f() {}",
        ),
        (
            "cfg_attr(true, expect(warnings))",
            "#[cfg_attr(true, expect(warnings, reason = \"evade\"))]\nfn f() {}",
        ),
        (
            "nested cfg_attr(all(), cfg_attr(true, allow(warnings)))",
            "#[cfg_attr(all(), cfg_attr(true, allow(warnings)))]\nfn f() {}",
        ),
        (
            "De Morgan nested cfg_attr(not(false), cfg_attr(not(any()), allow(warnings)))",
            "#[cfg_attr(not(false), cfg_attr(not(any()), allow(warnings)))]\nfn f() {}",
        ),
    ];
    for (desc, src) in neg_evasions {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            p.has_allow_lint("warnings"),
            "negative guard has_allow_lint must catch {desc}"
        );
    }

    let neg_derive = ParsedSource::parse(
        r#"
        #[cfg_attr(true, derive(Copy, Clone))]
        struct SecretKey([u8; 32]);

        #[cfg_attr(all(), cfg_attr(true, derive(Debug)))]
        struct TokenBytes { key: [u8; 32] }
        "#,
    )
    .unwrap();
    assert!(neg_derive.type_implements_or_derives("SecretKey", "Copy"));
    assert!(neg_derive.type_implements_or_derives("SecretKey", "Clone"));
    assert!(neg_derive.type_implements_or_derives("TokenBytes", "Debug"));
    let audit_findings = audit_parsed_verifiers(&neg_derive);
    assert!(
        audit_findings
            .iter()
            .any(|f| f.item_name == "SecretKey"
                && f.kind == VerifierAuditKind::ForbiddenSecretDerive),
        "verifier audit must catch #[cfg_attr(true, derive(Copy, Clone))] on SecretKey"
    );

    let neg_path = ParsedSource::parse(
        r#"
        #[cfg_attr(true, path = "evil.rs")]
        mod hidden;
        "#,
    )
    .unwrap();
    assert_eq!(
        neg_path.forbidden_file_inclusion_directive(),
        Some("#[path = ...]")
    );

    // Dead negative cfg_attr (provably false in both prod and test) must NOT false-positive
    let dead_neg = ParsedSource::parse(
        r#"
        #[cfg_attr(false, allow(warnings))]
        #[cfg_attr(any(), allow(warnings))]
        #[cfg_attr(test, cfg_attr(not(test), allow(warnings)))]
        fn clean() {}

        #[cfg_attr(not(all()), path = "never.rs")]
        mod inline_ok {}
        "#,
    )
    .unwrap();
    assert!(!dead_neg.has_allow_lint("warnings"));
    assert_eq!(dead_neg.forbidden_file_inclusion_directive(), None);

    // 5) Bypass class 5: #[cfg(test)] stripped inside bodies AND shadowing for all 11 item kinds
    let cfg_test_in_body = ParsedSource::parse(
        r#"
        fn compute() -> u32 {
            #[cfg(test)]
            {
                unsafe { core::ptr::read_volatile(0 as *const u32) };
                required_call();
            }
            #[cfg(not(not(test)))]
            required_call();
            42
        }
        "#,
    )
    .expect("non-shadowing #[cfg(test)] statements in fn body must parse and be stripped");
    let compute_body = cfg_test_in_body.fn_body("compute").unwrap();
    assert!(!compute_body.contains_call("required_call"));
    assert!(!compute_body.has_unsafe_block());

    let shadowing_cases = [
        (
            "Item::Trait",
            "trait Sealed {} #[cfg(test)] trait Sealed {}",
        ),
        (
            "Item::TraitAlias",
            "trait MyAlias = Send; #[cfg(test)] trait MyAlias = Sync;",
        ),
        ("Item::Type", "type Key = u64; #[cfg(test)] type Key = u32;"),
        (
            "Item::Const",
            "const LIMIT: usize = 10; #[cfg(test)] const LIMIT: usize = 99;",
        ),
        (
            "Item::Static",
            "static FLAG: bool = false; #[cfg(test)] static FLAG: bool = true;",
        ),
        ("Item::Fn", "fn work() {} #[cfg(test)] fn work() {}"),
        ("Item::Struct", "struct Token; #[cfg(test)] struct Token;"),
        ("Item::Enum", "enum Mode { A } #[cfg(test)] enum Mode { B }"),
        (
            "Item::Union",
            "union Raw { a: u8 } #[cfg(test)] union Raw { b: u16 }",
        ),
        ("Item::Mod", "mod inner {} #[cfg(test)] mod inner {}"),
        (
            "Item::Impl trait",
            "struct S; trait T {} impl T for S {} #[cfg(test)] impl T for S {}",
        ),
        (
            "Item::Impl method",
            "struct S; impl S { fn m(&self) {} #[cfg(test)] fn m(&self) {} }",
        ),
        (
            "TraitItem::Fn",
            "trait T { fn m(&self) {} #[cfg(test)] fn m(&self) {} }",
        ),
        (
            "De Morgan cfg(not(not(test))) trait shadowing",
            "trait Sealed {} #[cfg(not(not(test)))] trait Sealed {}",
        ),
    ];
    for (desc, src) in shadowing_cases {
        assert!(
            ParsedSource::parse(src).is_err(),
            "ParsedSource::parse must reject #[cfg(test)] shadowing for {desc}: {src}"
        );
    }

    // 6) Fail-closed on malformed cfg(...) and cfg_attr(...)
    let malformed_cases = [
        "#[cfg] fn f() {}",
        "#[cfg = \"unix\"] fn f() {}",
        "#[cfg()] fn f() {}",
        "#[cfg(not())] fn f() {}",
        "#[cfg(not(a, b))] fn f() {}",
        "#[cfg(unknown(a))] fn f() {}",
        "#[cfg(all = \"x\")] fn f() {}",
        "#[cfg(feature = 123)] fn f() {}",
        "#[cfg(unix windows)] fn f() {}",
        "#[cfg_attr] fn f() {}",
        "#[cfg_attr = \"x\"] fn f() {}",
        "#[cfg_attr()] fn f() {}",
        "#[cfg_attr(123, allow(warnings))] fn f() {}",
        "#[cfg_attr(true, @@@)] fn f() {}",
        "#[cfg_attr(true, cfg_attr(not(), allow(warnings)))] fn f() {}",
    ];
    for src in malformed_cases {
        assert!(
            ParsedSource::parse(src).is_err(),
            "ParsedSource::parse must fail closed on malformed cfg/cfg_attr: {src}"
        );
    }

    // Deeply nested cfg_attr beyond MAX_ATTR_UNWRAP_DEPTH fails closed without stack overflow
    let deep_cfg_open = "cfg_attr(true, ".repeat(20);
    let deep_cfg_close = ")".repeat(20);
    let deep_cfg_src = format!("#[{deep_cfg_open}allow(warnings){deep_cfg_close}]\nfn f() {{}}");
    assert!(
        ParsedSource::parse(&deep_cfg_src).is_err(),
        "deeply nested cfg_attr beyond MAX_ATTR_UNWRAP_DEPTH must fail closed"
    );

    // 7) Legitimate workspace cfg/cfg_attr patterns must continue to pass cleanly
    let legit_workspace_patterns = r#"
        #![cfg_attr(not(test), no_std)]

        mod sync {
            #[cfg(all(loom, test))]
            pub use loom::cell::UnsafeCell;

            #[cfg(not(all(loom, test)))]
            pub struct UnsafeCell<T>(core::cell::UnsafeCell<T>);
        }

        pub struct PinnedSelfRef {
            #[cfg_attr(not(test), expect(dead_code, reason = "starter"))]
            buf: [u8; 32],
        }

        pub fn simd_dispatch() {
            #[cfg(target_arch = "x86_64")]
            {
                let _ = 1;
            }
            #[cfg(target_arch = "aarch64")]
            {
                let _ = 2;
            }
            #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
            {
                let _ = 3;
            }
        }

        #[cfg(test)]
        mod tests {
            #[cfg_attr(miri, ignore)]
            fn helper_test() {}
        }
    "#;
    let legit = ParsedSource::parse(legit_workspace_patterns)
        .expect("legitimate workspace cfg/cfg_attr patterns must parse cleanly");
    assert!(legit.has_inner_attr("#![cfg_attr(not(test), no_std)]"));
    assert!(!legit.has_allow_lint("warnings"));
    assert!(legit.fn_body("simd_dispatch").is_some());
    assert!(!legit.contains_ident("helper_test"));

    // 8) DrillContract::assert_rejects_bypasses & assert_guard_rejects_bypasses
    let contract = DrillContract::new("cfg_bypass.rs")
        .require_struct_repr("Frame", "C")
        .forbid_trait_on_type("Secret", "Copy")
        .require_fn_calls("process", &["verify"]);
    contract.assert_rejects_bypasses(&[
        (
            "cfg(not(test)) in body",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(not(test))] { verify(); } }",
        ),
        (
            "cfg(false) in body",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(false)] verify(); }",
        ),
        (
            "cfg(not(all())) in body",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(not(all()))] verify(); }",
        ),
        (
            "cfg_attr(any(), repr(C))",
            "#[cfg_attr(any(), repr(C))] struct Frame(u8); struct Secret(u8); fn process() { verify(); }",
        ),
        (
            "cfg_attr(true, derive(Copy))",
            "#[repr(C)] struct Frame(u8); #[cfg_attr(true, derive(Copy))] struct Secret(u8); fn process() { verify(); }",
        ),
        (
            "cfg(test) body + trait shadow",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); trait S {} #[cfg(test)] trait S {} fn process() { #[cfg(test)] verify(); }",
        ),
    ]);
    assert_guard_rejects_bypasses(
        "cfg_bypass.rs",
        |_name, src| contract.verify(src),
        &[(
            "De Morgan not(any(test, windows))",
            "#[repr(C)] struct Frame(u8); struct Secret(u8); fn process() { #[cfg(not(any(test, windows)))] verify(); }",
        )],
    );
}

fn test_unified_visit_taint_shadowing_sealed_reexport_and_cfg_agnostic_safety() {
    use ex_guard_kit::{
        VerifierAuditKind, audit_parsed_verifiers, audit_safety_comments_cfg_agnostic,
        check_safety_comments_cfg_agnostic,
    };
    use std::io::Write;
    use std::process::{Command, Stdio};

    // 1) syn::visit::Visit descent in TaintAnalyzer across Repeat/Struct/Range/Async/Await
    let visit_taint_bypasses = [
        (
            "Expr::Repeat",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let arr = [a == b; 1];
                arr[0]
            }
            "#,
        ),
        (
            "Expr::Struct",
            r#"
            struct Wrap { ok: bool }
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let w = Wrap { ok: a == b };
                w.ok
            }
            "#,
        ),
        (
            "Expr::Range",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let r = 0..((a == b) as usize);
                r.end == 1
            }
            "#,
        ),
        (
            "Expr::Async + Expr::Await",
            r#"
            async fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let fut = async { a == b };
                fut.await
            }
            "#,
        ),
    ];
    for (label, src) in visit_taint_bypasses {
        let parsed = ParsedSource::parse(src).expect("visit taint bypass");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "TaintAnalyzer Visit descent must catch `{label}`"
        );
    }

    // 2) syn::visit::Visit descent in SecretArgFlowAnalyzer across Repeat/Struct/Range/Async
    let flow_visit_cases = [
        ("Repeat", "fn f(s: &[u8]) { let _ = [sink(s); 1]; }"),
        (
            "Struct",
            "struct W { v: bool } fn f(s: &[u8]) { let _ = W { v: sink(s) }; }",
        ),
        ("Range", "fn f(s: &[u8]) { let _ = 0..(sink(s) as usize); }"),
        (
            "Async",
            "async fn f(s: &[u8]) { let _ = async { sink(s) }.await; }",
        ),
    ];
    for (label, src) in flow_visit_cases {
        let parsed = ParsedSource::parse(src).expect("flow visit case");
        let body = parsed.fn_body("f").expect("f body");
        assert!(
            body.has_call_with_tainted_arg(&["sink"], &["s"], &[], &[]),
            "SecretArgFlowAnalyzer Visit descent must detect flow inside `{label}`"
        );
    }

    // 3) use aliases, local fn-pointer bindings, and block-wrapped closures
    let alias_fnptr_closure_cases = [
        (
            "use PartialEq as PE",
            r#"
            use core::cmp::PartialEq as PE;
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                PE::eq(a, b)
            }
            "#,
        ),
        (
            "local fn pointer binding",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let cmp = PartialEq::eq;
                cmp(&a, &b)
            }
            "#,
        ),
        (
            "block-wrapped closure in iter().all",
            r#"
            fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                a.iter().zip(b.iter()).all({ |(&x, &y)| x == y })
            }
            "#,
        ),
    ];
    for (label, src) in alias_fnptr_closure_cases {
        let parsed = ParsedSource::parse(src).expect("alias/fnptr/closure case");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            parsed.fn_params_have_short_circuit_with_helpers(&body, &[]),
            "TaintAnalyzer must catch `{label}`"
        );
    }

    // 4) Same-file shadowed `safe_ct_calls` (`fn ct_eq { a == b }`) vs canonical ct_eq
    let shadowed_ct_eq = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool { a == b }
        fn verify(x: &[u8], y: &[u8]) -> bool { ct_eq(x, y) }
        "#,
    )
    .expect("shadowed ct_eq");
    assert!(
        shadowed_ct_eq.fn_params_have_short_circuit_with_helpers(
            &shadowed_ct_eq.fn_body("verify").unwrap(),
            &["ct_eq"]
        ),
        "same-file shadowed fn ct_eq using == must be rejected even when in safe_ct_calls"
    );

    let canonical_ct_eq = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            std::hint::black_box(diff) == 0
        }
        fn verify(x: &[u8], y: &[u8]) -> bool { ct_eq(x, y) }
        "#,
    )
    .expect("canonical ct_eq");
    assert!(
        !canonical_ct_eq.fn_params_have_short_circuit_with_helpers(
            &canonical_ct_eq.fn_body("verify").unwrap(),
            &["ct_eq"]
        ),
        "delegation to canonical constant-time same-file ct_eq must pass"
    );

    // 5) BitwiseAccumulator in if/match: allowed outside loops, rejected inside loops
    let acc_if_outside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            if std::hint::black_box(diff) != 0 { false } else { true }
        }
        "#,
    )
    .expect("acc if outside loop");
    assert!(
        !acc_if_outside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator in top-level if after loop must be allowed"
    );

    let acc_match_outside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if a.len() != b.len() { return false; }
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
            }
            match std::hint::black_box(diff) {
                0 => true,
                _ => false,
            }
        }
        "#,
    )
    .expect("acc match outside loop");
    assert!(
        !acc_match_outside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator in top-level match after loop must be allowed"
    );

    let acc_if_inside_loop = ParsedSource::parse(
        r#"
        fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            let mut diff = 0u8;
            for (&x, &y) in a.iter().zip(b.iter()) {
                diff |= x ^ y;
                if diff != 0 {
                    diff |= 1;
                }
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .expect("acc if inside loop");
    assert!(
        acc_if_inside_loop
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "BitwiseAccumulator branching inside a loop must be rejected"
    );

    // 6) Source-aware branchless integer select: exact arity & shadow checks
    let select_bad_cases = [
        (
            "shadowed fn black_box",
            r#"
            fn black_box(x: u8) -> u8 { if x == 1 { 1 } else { 0 } }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "shadowed mod hint",
            r#"
            mod hint { pub fn black_box(x: u8) -> u8 { x } }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(hint::black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "non-std use alias as black_box",
            r#"
            use crate::sneaky as black_box;
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(black_box(c & 1));
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "shadowed trait BitOr",
            r#"
            trait BitOr { fn bitor(self, rhs: u8) -> u8; }
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub(std::hint::black_box(c & 1));
                BitOr::bitor(a & m, b & !m)
            }
            "#,
        ),
        (
            "wrong arity on u8::wrapping_neg",
            r#"
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = u8::wrapping_neg(std::hint::black_box(c & 1), a);
                (a & m) | (b & !m)
            }
            "#,
        ),
        (
            "wrong arity on method wrapping_sub",
            r#"
            fn ct_select(c: u8, a: u8, b: u8) -> u8 {
                let m = 0u8.wrapping_sub();
                (a & m) | (b & !m)
            }
            "#,
        ),
    ];
    for (label, src) in select_bad_cases {
        let parsed = ParsedSource::parse(src).expect("select bad case");
        let body = parsed.fn_body("ct_select").expect("ct_select body");
        assert!(
            !body.is_branchless_integer_select_in_source(&parsed),
            "branchless select must reject `{label}`"
        );
    }

    let select_good_std_imports = ParsedSource::parse(
        r#"
        use std::hint::black_box;
        use core::ops::BitOr;
        fn ct_select(c: u8, a: u8, b: u8) -> u8 {
            let m = 0u8.wrapping_sub(black_box(c & 1));
            BitOr::bitor(a & m, b & !m)
        }
        "#,
    )
    .expect("select good std imports");
    assert!(
        select_good_std_imports
            .fn_body("ct_select")
            .unwrap()
            .is_branchless_integer_select_in_source(&select_good_std_imports),
        "branchless select with standard std::hint::black_box and core::ops::BitOr must pass"
    );

    // 7) Sealed module re-export leaks
    let sealed_leak_cases = [
        (
            "pub use sealed as exposed",
            "mod sealed { pub trait Sealed {} } pub use sealed as exposed; pub trait TokenVerifier: sealed::Sealed {}",
        ),
        (
            "pub use self::sealed",
            "mod sealed { pub trait Sealed {} } pub use self::sealed; pub trait TokenVerifier: sealed::Sealed {}",
        ),
        (
            "pub use sealed::{self}",
            "mod sealed { pub trait Sealed {} } pub use sealed::{self}; pub trait TokenVerifier: sealed::Sealed {}",
        ),
    ];
    for (label, src) in sealed_leak_cases {
        let parsed = ParsedSource::parse(src).expect("sealed leak case");
        let findings = audit_parsed_verifiers(&parsed);
        assert!(
            findings.iter().any(|f| {
                f.kind == VerifierAuditKind::UnsealedVerifierTrait && f.item_name == "TokenVerifier"
            }),
            "sealed module re-export `{label}` must be flagged: {findings:?}"
        );
    }

    // 8) Cfg-agnostic safety auditing (API + CLI --mode safety + --stdin-safety)
    let cfg_test_unsafe_src = "\
#[cfg(test)]
mod tests {
    fn helper(p: *const u8) -> u8 {
        unsafe { *p }
    }
}
";
    let preserved =
        ParsedSource::parse_preserving_tests(cfg_test_unsafe_src).expect("parse_preserving_tests");
    assert!(
        preserved.fn_body("helper").is_some(),
        "parse_preserving_tests must preserve #[cfg(test)] items"
    );
    let cfg_findings =
        audit_safety_comments_cfg_agnostic(cfg_test_unsafe_src).expect("cfg-agnostic audit");
    assert_eq!(
        cfg_findings.len(),
        1,
        "expected 1 finding: {cfg_findings:?}"
    );
    assert_eq!(cfg_findings[0].line, 4);
    assert!(
        check_safety_comments_cfg_agnostic(cfg_test_unsafe_src).is_err(),
        "check_safety_comments_cfg_agnostic must reject undocumented #[cfg(test)] unsafe"
    );

    let cfg_test_documented = "\
#[cfg(test)]
mod tests {
    fn helper(p: *const u8) -> u8 {
        // SAFETY: test pointer comes from a live local binding.
        unsafe { *p }
    }
}
";
    assert!(
        check_safety_comments_cfg_agnostic(cfg_test_documented).is_ok(),
        "documented #[cfg(test)] unsafe must pass cfg-agnostic safety check"
    );

    let bin = env!("CARGO_BIN_EXE_ex-guard-audit");
    let mut child = Command::new(bin)
        .arg("--stdin-safety")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ex-guard-audit --stdin-safety");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(cfg_test_unsafe_src.as_bytes())
        .unwrap();
    let out = child.wait_with_output().expect("wait ex-guard-audit");
    assert!(
        !out.status.success(),
        "--stdin-safety must exit non-zero on undocumented #[cfg(test)] unsafe"
    );
    let stdout = String::from_utf8(out.stdout).expect("utf-8 json");
    assert!(
        stdout.contains("\"line\":4,\"kind\":\"missing_safety_comment\""),
        "--stdin-safety must report line 4 missing_safety_comment: {stdout}"
    );
}

fn test_struct_field_type_contains_mut_ptr() {
    let direct_mut = r#"
use std::marker::PhantomData;
pub struct ReadOnlySlot<T> {
    _marker: PhantomData<*mut T>,
}
"#;
    let parsed = ParsedSource::parse(direct_mut).expect("direct *mut T parses");
    assert!(parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker"));

    let comment_marker_in_str_before_mut = r#"
use std::marker::PhantomData;
const FAKE_BLOCK: &str = "/*";
const FAKE_LINE: &str = "//";
pub struct ReadOnlySlot<T> {
    _marker: PhantomData<*mut T>,
}
"#;
    let parsed = ParsedSource::parse(comment_marker_in_str_before_mut)
        .expect("string literal with comment markers parses");
    assert!(
        parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker"),
        "string literals containing /* or // must not blind AST inspection"
    );

    let nested_tuple_mut = r#"
use std::marker::PhantomData;
pub struct ReadOnlySlot<T> {
    _marker: PhantomData<(*mut T,)>,
}
"#;
    let parsed = ParsedSource::parse(nested_tuple_mut).expect("nested tuple *mut T parses");
    assert!(parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker"));

    let nested_fn_ptr_mut = r#"
use std::marker::PhantomData;
pub struct ReadOnlySlot<T> {
    _marker: PhantomData<fn() -> *mut T>,
}
"#;
    let parsed = ParsedSource::parse(nested_fn_ptr_mut).expect("nested fn -> *mut T parses");
    assert!(parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker"));

    let nested_const_mut_ptr = r#"
use std::marker::PhantomData;
pub struct ReadOnlySlot<T> {
    _marker: PhantomData<*const *mut T>,
}
"#;
    let parsed = ParsedSource::parse(nested_const_mut_ptr).expect("*const *mut T parses");
    assert!(parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker"));

    let decoy_str_and_cfg_test_with_covariant = r#"
use std::marker::PhantomData;
const DECOY: &str = "struct ReadOnlySlot<T> { _marker: PhantomData<*mut T> }";
pub struct ReadOnlySlot<T> {
    _marker: PhantomData<*const T>,
}
#[cfg(test)]
mod tests {
    use std::marker::PhantomData;
    struct ReadOnlySlot<T> {
        _marker: PhantomData<*mut T>,
    }
}
"#;
    let parsed = ParsedSource::parse(decoy_str_and_cfg_test_with_covariant)
        .expect("covariant struct with decoy string and #[cfg(test)] parses");
    assert!(
        !parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker"),
        "decoy strings and #[cfg(test)] structs must not cause false positives"
    );

    let covariant_plain_t = r#"
use std::marker::PhantomData;
pub struct ReadOnlySlot<T> {
    _marker: PhantomData<T>,
}
"#;
    let parsed = ParsedSource::parse(covariant_plain_t).expect("PhantomData<T> parses");
    assert!(!parsed.struct_field_type_contains_mut_ptr("ReadOnlySlot", "_marker"));

    let tuple_struct = r#"
pub struct MutWrap<T>(*mut T);
pub struct ConstWrap<T>(*const T);
"#;
    let parsed = ParsedSource::parse(tuple_struct).expect("tuple structs parse");
    assert!(parsed.struct_field_type_contains_mut_ptr("MutWrap", "0"));
    assert!(!parsed.struct_field_type_contains_mut_ptr("ConstWrap", "0"));
}

fn test_require_no_std_use_rename_discard_and_local_bindings() {
    let contract = DrillContract::new("nostd_sample.rs").require_no_std();

    let valid_nostd = r#"
#![no_std]
use core::fmt::{self, Write};
pub struct Log;
impl Write for Log {
    fn write_str(&mut self, _s: &str) -> fmt::Result { Ok(()) }
}
#[cfg(test)]
mod tests {
    extern crate std;
    use std::string::String;
    fn helper() -> String { String::new() }
}
"#;
    assert!(
        contract.verify(valid_nostd).is_ok(),
        "pure #![no_std] crate (even with #[cfg(test)] std usage) must pass require_no_std"
    );

    contract.assert_rejects_bypasses(&[
        (
            "extern crate std under #![no_std]",
            "#![no_std]\nextern crate std;\npub fn f() {}",
        ),
        (
            "extern crate std as s under #![no_std]",
            "#![no_std]\nextern crate std as s;\npub fn f() {}",
        ),
        (
            "extern crate alloc under #![no_std]",
            "#![no_std]\nextern crate alloc;\npub fn f() {}",
        ),
        (
            "use std::fmt under #![no_std]",
            "#![no_std]\nuse std::fmt;\npub fn f() { let _ = core::any::type_name::<fmt::Error>(); }",
        ),
        (
            "use alloc::vec::Vec under #![no_std]",
            "#![no_std]\nuse alloc::vec::Vec;\npub fn f() {}",
        ),
        (
            "std::string::String path under #![no_std]",
            "#![no_std]\npub fn f() { let _ = std::string::String::new(); }",
        ),
        (
            "alloc::string::String path under #![no_std]",
            "#![no_std]\npub fn f() { let _ = alloc::string::String::new(); }",
        ),
        (
            "missing #![no_std]",
            "use core::fmt;\npub fn f() {}",
        ),
    ]);

    // UseTree::Rename discard `as _` must not satisfy has_use_path or contains_use_or_path_prefix
    let discarded_rename = ParsedSource::parse(
        r#"
use core::ptr::read_volatile as _;
use core::fmt as _;
use core::mem::{self as _};
"#,
    )
    .expect("discarded renames parse");
    assert!(!discarded_rename.has_use_path(&["core", "ptr", "read_volatile"]));
    assert!(!discarded_rename.contains_use_or_path_prefix(&["core", "fmt"]));
    assert!(
        discarded_rename
            .use_aliases_for_path(&["core", "fmt"])
            .is_empty()
    );
    assert!(
        discarded_rename
            .use_aliases_for_path(&["core", "mem"])
            .is_empty()
    );

    // Non-underscore renames, globs, and aliases must still match accurately
    let valid_imports = ParsedSource::parse(
        r#"
use core::ptr as p;
use core::ptr::*;
use core::fmt::{self as f, Write as W};
"#,
    )
    .expect("valid renames and globs parse");
    assert!(valid_imports.has_use_path(&["core", "ptr"]));
    assert!(valid_imports.has_use_path(&["core", "fmt", "Write"]));
    assert!(valid_imports.has_use_glob(&["core", "ptr"]));
    assert!(!valid_imports.has_use_glob(&["core", "fmt"]));
    assert_eq!(
        valid_imports.use_aliases_for_path(&["core", "ptr"]),
        vec!["p".to_string()]
    );
    assert_eq!(
        valid_imports.use_aliases_for_path(&["core", "fmt"]),
        vec!["f".to_string()]
    );

    // contains_method_call and has_local_binding
    let body_src = ParsedSource::parse(
        r#"
pub unsafe fn with_closure_shadow(addr: *const u32) -> u32 {
    let read_volatile = |p: *const u32| unsafe { *p };
    unsafe { read_volatile(addr) }
}
pub unsafe fn with_method_call(addr: *const u32) -> u32 {
    unsafe { addr.read_volatile() }
}
"#,
    )
    .expect("body helpers source parses");
    let shadow_body = body_src
        .unique_fn_body("body.rs", "with_closure_shadow")
        .expect("with_closure_shadow");
    assert!(shadow_body.has_local_binding("read_volatile"));
    assert!(!shadow_body.has_local_binding("write_volatile"));
    assert!(!shadow_body.contains_method_call("read_volatile"));

    let method_body = body_src
        .unique_fn_body("body.rs", "with_method_call")
        .expect("with_method_call");
    assert!(!method_body.has_local_binding("read_volatile"));
    assert!(method_body.contains_method_call("read_volatile"));
}

fn test_hardened_cfg_attr_indirect_taint_zeroize_where_sealed_and_ufcs_len() {
    // 1) Recursive Kleene 3-valued cfg_attr evaluation
    let cfg_attr_prod_split = r#"
#[cfg_attr(true, cfg(not(test)))]
pub fn split_fn() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_prod_split).is_err(),
        "#[cfg_attr(true, cfg(not(test)))] must be rejected as a prod/test split"
    );

    let cfg_attr_nested_split = r#"
#[cfg_attr(true, cfg_attr(all(), cfg(not(test))))]
pub fn nested_split_fn() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_nested_split).is_err(),
        "nested #[cfg_attr(true, cfg_attr(all(), cfg(not(test))))] must be rejected"
    );

    let cfg_attr_test_false_split = r#"
#[cfg_attr(test, cfg(false))]
pub fn test_false_split() {}
"#;
    assert!(
        ParsedSource::parse(cfg_attr_test_false_split).is_err(),
        "#[cfg_attr(test, cfg(false))] is equivalent to cfg(not(test)) and must be rejected"
    );

    let cfg_attr_decoy = r#"
pub fn zeroize_bytes(buf: &mut [u8]) {
    #[cfg_attr(true, cfg(false))]
    for b in buf.iter_mut() {
        unsafe { core::ptr::write_volatile(b, 0); }
    }
    #[cfg_attr(true, cfg_attr(all(), cfg(false)))]
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}
"#;
    let parsed_decoy = ParsedSource::parse(cfg_attr_decoy).expect("cfg_attr decoy parses");
    let decoy_body = parsed_decoy
        .fn_body("zeroize_bytes")
        .expect("zeroize_bytes");
    assert!(
        !decoy_body.has_volatile_zeroize_in_loop("buf"),
        "#[cfg_attr(true, cfg(false))] decoy loop must be stripped"
    );
    assert!(
        !decoy_body.has_compiler_fence_seq_cst(),
        "nested #[cfg_attr(true, cfg_attr(all(), cfg(false)))] decoy fence must be stripped"
    );

    let cfg_attr_false_outer_kept = r#"
#[cfg_attr(false, cfg(false))]
pub fn kept_fn() -> u32 { 7 }
"#;
    let parsed_kept =
        ParsedSource::parse(cfg_attr_false_outer_kept).expect("false outer cfg_attr kept");
    assert!(
        parsed_kept.fn_body("kept_fn").is_some(),
        "#[cfg_attr(false, cfg(false))] does not emit cfg(false) and must be kept"
    );

    for (label, src) in [
        (
            "unknown outer cfg_attr emitting cfg(not(test))",
            "#[cfg_attr(unix, cfg(not(test)))]\npub fn f() {}",
        ),
        (
            "unknown outer cfg_attr emitting cfg(false)",
            "#[cfg_attr(unix, cfg(false))]\npub fn f() {}",
        ),
        (
            "unknown outer cfg_attr emitting cfg(test)",
            "#[cfg_attr(unix, cfg(test))]\npub fn f() {}",
        ),
        (
            "nested unknown outer cfg_attr emitting cfg(false)",
            "#[cfg_attr(unix, cfg_attr(true, cfg(false)))]\npub fn f() {}",
        ),
    ] {
        assert!(
            ParsedSource::parse(src).is_err(),
            "{label} must fail closed"
        );
    }

    // 2) Container-aware closure & fn-pointer taint propagation + fail-closed indirect calls
    let indirect_and_closure_bypasses = [
        (
            "tuple-field indirect fn call (f.0)(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = (<[u8]>::eq, 0u8);
                (f.0)(a, b)
            }
            "#,
        ),
        (
            "array-indexed indirect fn call [<[u8]>::eq][0](a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                [<[u8]>::eq][0](a, b)
            }
            "#,
        ),
        (
            "rebound closure let g = f; g(a, b)",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let g = f;
                g(a, b)
            }
            "#,
        ),
        (
            "nested block rebound closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                {
                    let g = f;
                    g(a, b)
                }
            }
            "#,
        ),
        (
            "tuple-stored closure extracted via destructuring",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let pair = (|x: &[u8], y: &[u8]| x == y, 0u8);
                let (g, _) = pair;
                g(a, b)
            }
            "#,
        ),
        (
            "array-stored closure extracted via index",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let arr = [f];
                let g = arr[0];
                g(a, b)
            }
            "#,
        ),
        (
            "struct-stored fn pointer extracted via field",
            r#"
            struct Holder { cmp: fn(&[u8], &[u8]) -> bool }
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let h = Holder { cmp: <[u8]>::eq };
                let g = h.cmp;
                g(a, b)
            }
            "#,
        ),
        (
            "reference-stored closure invoked via deref",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let r = &f;
                (*r)(a, b)
            }
            "#,
        ),
        (
            "reassigned local closure",
            r#"
            pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
                let f = |x: &[u8], y: &[u8]| x == y;
                let mut g = |_: &[u8], _: &[u8]| false;
                g = f;
                g(a, b)
            }
            "#,
        ),
    ];
    for (label, src) in indirect_and_closure_bypasses {
        let parsed = ParsedSource::parse(src).expect("bypass snippet parses");
        let body = parsed.fn_body("ct_eq").expect("ct_eq body");
        assert!(
            body.has_short_circuit_on_params(&[]),
            "bypass `{label}` must be rejected by taint analysis"
        );
    }

    // 3) Buffer-bound volatile zeroize loops & non-volatile buf writes
    let empty_range_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for _ in 0..0 {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("empty range zeroize parses");
    assert!(
        !empty_range_zeroize
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_volatile_zeroize_in_loop("buf"),
        "for _ in 0..0 volatile loop must fail has_volatile_zeroize_in_loop"
    );

    let const_range_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for _ in 0..1 {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr(), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("const range zeroize parses");
    assert!(
        !const_range_zeroize
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_volatile_zeroize_in_loop("buf"),
        "unbound 0..1 volatile loop must fail has_volatile_zeroize_in_loop"
    );

    let non_volatile_plus_volatile = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = 0;
            }
            for b in buf.iter_mut() {
                unsafe { core::ptr::write_volatile(b, 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("mixed non-volatile zeroize parses");
    assert!(
        non_volatile_plus_volatile
            .fn_body("zeroize_bytes")
            .unwrap()
            .has_non_volatile_write_to_buf("buf"),
        "non-volatile *b = 0 write must be detected by has_non_volatile_write_to_buf"
    );

    let valid_len_bound_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let n = buf.len();
            let ptr = buf.as_mut_ptr();
            for i in 0..n {
                unsafe { core::ptr::write_volatile(ptr.add(i), 0); }
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("len-bound zeroize parses");
    let valid_len_body = valid_len_bound_zeroize.fn_body("zeroize_bytes").unwrap();
    assert!(
        valid_len_body.has_volatile_zeroize_in_loop("buf")
            && !valid_len_body.has_non_volatile_write_to_buf("buf"),
        "valid len-bound volatile zeroize loop must pass"
    );

    let valid_while_zeroize = ParsedSource::parse(
        r#"
        pub fn zeroize_bytes(buf: &mut [u8]) {
            let mut i = 0usize;
            while i < buf.len() {
                unsafe { core::ptr::write_volatile(buf.as_mut_ptr().add(i), 0); }
                i += 1;
            }
            core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        }
        "#,
    )
    .expect("while zeroize parses");
    let valid_while_body = valid_while_zeroize.fn_body("zeroize_bytes").unwrap();
    assert!(
        valid_while_body.has_volatile_zeroize_in_loop("buf")
            && !valid_while_body.has_non_volatile_write_to_buf("buf"),
        "valid while-loop volatile zeroize must pass"
    );

    // 4) Rust 2024 where-clause trait sealing
    let where_sealed_ok = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait TokenVerifier
where
    Self: sealed::Sealed,
{
    fn verify(&self, token: &[u8]) -> bool;
}
"#;
    assert!(
        check_verifier_sealing(where_sealed_ok).is_ok(),
        "valid Rust 2024 `where Self: sealed::Sealed` verifier trait must pass"
    );

    let where_sealed_leaked = r#"
mod sealed {
    pub trait Sealed {}
}
pub use sealed::Sealed;
pub trait TokenVerifier
where
    Self: sealed::Sealed,
{
    fn verify(&self, token: &[u8]) -> bool;
}
"#;
    let leaked_findings = audit_verifier_sealing(where_sealed_leaked).expect("leaked parses");
    assert!(
        leaked_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
        "where-clause Sealed trait with public re-export must be flagged"
    );

    let where_sealed_wrong_ty = r#"
mod sealed {
    pub trait Sealed {}
}
pub trait TokenVerifier<T>
where
    T: sealed::Sealed,
{
    fn verify(&self, token: &T) -> bool;
}
"#;
    let wrong_ty_findings = audit_verifier_sealing(where_sealed_wrong_ty).expect("wrong ty parses");
    assert!(
        wrong_ty_findings
            .iter()
            .any(|f| f.kind == VerifierAuditKind::UnsealedVerifierTrait),
        "`where T: sealed::Sealed` does not seal Self and must be flagged"
    );

    // 5) UFCS slice length exemption (<[u8]>::len(a) and <[u8]>::is_empty(a))
    let ufcs_len_safe = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if <[u8]>::len(a) != <[u8]>::len(b) {
                return false;
            }
            if <[u8]>::is_empty(a) {
                return true;
            }
            let mut diff = 0u8;
            for i in 0..<[u8]>::len(a) {
                diff |= a[i] ^ b[i];
            }
            std::hint::black_box(diff) == 0
        }
        "#,
    )
    .expect("UFCS slice len parses");
    assert!(
        !ufcs_len_safe
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "UFCS `<[u8]>::len(a)` and `<[u8]>::is_empty(a)` must be exempted from secret taint"
    );

    let ufcs_other_call_unsafe = ParsedSource::parse(
        r#"
        pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
            if <[u8]>::eq(a, b) {
                return true;
            }
            false
        }
        "#,
    )
    .expect("UFCS eq parses");
    assert!(
        ufcs_other_call_unsafe
            .fn_body("ct_eq")
            .unwrap()
            .has_short_circuit_on_params(&[]),
        "UFCS `<[u8]>::eq(a, b)` must remain rejected"
    );
}

fn main() {
    test_rust2024_literals_comments_and_lifetimes();
    test_unsafe_attrs_and_extern_fn();
    test_safety_comments_and_cfg_test_spoofing();
    test_wildcard_match_arms_and_control_flow();
    test_calls_drop_and_strict_provenance();
    test_drill_suite_runner_and_raii_cleanup();
    test_macro_nested_calls_and_literals();
    test_trait_default_method_collection();
    test_use_or_path_prefix_and_item_scoped_fn_helpers();
    test_lexical_safety_comment_bypasses();
    test_hardened_ast_primitives();
    test_struct_privacy_generic_calls_and_unsafe_extern_safe_fn();
    test_tuple_struct_privacy_and_reference_param_helpers();
    test_has_pub_sealed_unit_struct_universal();
    test_drill_suite_rejects_empty_main_stub_with_guard_and_driver();
    test_has_type_param_bounds_order_independent();
    test_nested_secret_shadowing_and_early_return_rollback();
    test_macro_body_scanning_across_all_visitors();
    test_blanket_lint_guard_and_scoped_unsafe_calls();
    test_unified_ct_taint_analysis_and_branchless_select();
    test_l1_l3_structural_ast_helpers();
    test_universal_quantifiers_and_cfg_attr_derives();
    test_macro_wrapped_unsafe_and_as_casts();
    test_structured_predicates_and_return_paren_taint();
    test_drill_contract_and_verifier_sealing_audit();
    test_typed_taint_loop_branches_select_combinators_and_secret_flow();
    test_part1_forbid_warnings_custom_drills_includes_and_macro_rules();
    test_part2_cfg_spoofing_use_aliases_and_negative_trait_proof();
    test_part3_taint_let_else_ordering_iterators_closures_nested_fn_and_reduce();
    test_semantic_ast_predicates_and_literal_spoofing();
    test_drill_suite_default_verifier_audit_and_workspace_scan();
    test_single_pass_parse_sealed_mod_and_hardened_contracts();
    test_branchless_select_allowlist_and_depth_independent_taint();
    test_fail_closed_drill_suite_recursive_cfg_and_verifier_audit_hardening();
    test_ex_guard_audit_cli_json_and_inline_cfg_test_regression();
    test_non_exhaustive_newtype_privacy_and_streaming_budget_guards();
    test_kleene_cfg_and_polarity_cfg_attr_normalization();
    test_unified_visit_taint_shadowing_sealed_reexport_and_cfg_agnostic_safety();
    test_struct_field_type_contains_mut_ptr();
    test_require_no_std_use_rename_discard_and_local_bindings();
    test_hardened_cfg_attr_indirect_taint_zeroize_where_sealed_and_ufcs_len();
    println!("ex-guard-kit self-tests: all 41 groups passed.");
}
