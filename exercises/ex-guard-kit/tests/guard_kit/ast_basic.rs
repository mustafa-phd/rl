#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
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
        !pf.fn_body("ct_select_index")
            .unwrap()
            .is_branchless_integer_select()
    );
    assert!(
        !pf.fn_body("ct_select_bool")
            .unwrap()
            .is_branchless_integer_select()
    );
    assert!(
        pf.fn_body("ct_select_clean")
            .unwrap()
            .is_branchless_integer_select()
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
    assert!(pm.has_unsafe_extern_safe_fn("C", "rl_drill02_triple_wrapping"));
    assert!(!pm.has_unsafe_extern_safe_fn("C", "other_fn"));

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

    // 2) taint analysis داخل Stmt::Macro (تعابير وجمل) و Expr::Macro مع احترام التظليل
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
    assert!(body.has_shift_by_const("<<", 1));
    assert!(body.has_shift_by_const(">>", 4));
    assert!(!body.has_shift_by_const("<<", 2));
    assert!(body.contains_method_or_path_call("chunks_exact"));
    assert!(body.contains_method_or_path_call("size_of"));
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
    assert!(body.has_any_mut_reborrow());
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
        assert!(!b.has_shift_by_const("<<", 1));
        assert!(!b.has_shift_by_const(">>", 4));
        assert!(!b.contains_method_or_path_call("size_of"));
        assert!(!b.has_call_with_int_arg("chunks_exact", 8));
        assert!(!b.has_call_with_const_int_generic("as_chunks", 8));
        assert!(!b.has_array_type_len("u8", 8));
        assert!(!b.has_array_len_const(8));
        assert!(!b.has_index_expr());
        assert!(!b.has_index_by_int(0));
        assert!(!b.has_any_mut_reborrow());
        assert!(!b.has_mut_local_binding("state"));
        assert!(!b.has_disjoint_mut_slice_pattern("state", 2));
    }
}

fn test_hrtb_fn_pointer() {
    for valid in [
        "pub fn measure(f: for<'a> fn(&'a str) -> &'a str) -> usize { f(\"ok\").len() }",
        "pub fn measure(f: Option<for<'a> fn(&'a str) -> &'a str>) -> usize { let _ = f; 0 }",
        "pub fn make() -> for<'a> fn(&'a str) -> &'a str { fn id(s: &str) -> &str { s } id }",
    ] {
        let p = ParsedSource::parse(valid).unwrap();
        let name = if valid.contains("fn make") {
            "make"
        } else {
            "measure"
        };
        let b = p.fn_body(name).unwrap();
        assert!(
            b.has_hrtb_fn_pointer(),
            "valid HRTB fn pointer must pass: {valid}"
        );
    }

    for invalid in [
        "pub fn measure<'a>(f: fn(&'a str) -> &'a str) -> usize { let _ = f; 0 }",
        "pub fn measure(f: fn(&str) -> &str) -> usize { let _ = f; 0 }",
        "pub fn measure<F: for<'a> Fn(&'a str) -> &'a str>(f: F) -> usize { f(\"ok\").len() }",
        "pub fn measure() -> usize { let _ = \"for<'a> fn(&'a str) -> &'a str\"; 0 }",
    ] {
        let p = ParsedSource::parse(invalid).unwrap();
        let b = p.fn_body("measure").unwrap();
        assert!(
            !b.has_hrtb_fn_pointer(),
            "non-HRTB or trait-bound fn must be rejected: {invalid}"
        );
    }
}

pub fn run() {
    test_rust2024_literals_comments_and_lifetimes();
    test_unsafe_attrs_and_extern_fn();
    test_wildcard_match_arms_and_control_flow();
    test_calls_drop_and_strict_provenance();
    test_macro_nested_calls_and_literals();
    test_trait_default_method_collection();
    test_use_or_path_prefix_and_item_scoped_fn_helpers();
    test_hardened_ast_primitives();
    test_macro_body_scanning_across_all_visitors();
    test_l1_l3_structural_ast_helpers();
    test_macro_wrapped_unsafe_and_as_casts();
    test_semantic_ast_predicates_and_literal_spoofing();
    test_hrtb_fn_pointer();
}
