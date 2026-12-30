//! اختبارات تحصين مدقّق `ffi_audit`:
//! - القائمة البيضاء المغلقة للأساليب غير القابلة للذعر (رفض `wrapping_div` و`overflowing_rem` و`saturating_div` وغيرها)
//! - مقارن ثوابت `clamp(min, max)` للأعداد الصحيحة والعشرية مع النفي الأحادي
//! - التحقق العودي لأهلية `NPO` داخل `Option<T>` عبر `type` aliases والأقواس وحد العمق
//! - التحقق من المؤشرات الرفيعة (`Sized` + FFI-safe) في `NonNull<T>`

use ex_guard_audit::{ParsedSource, audit_foreign_mod_ffi};

fn assert_has_kind(src: &str, expected_kind: &str, label: &str) {
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings.iter().any(|f| f.kind == expected_kind),
        "case `{label}` must emit `{expected_kind}`, got: {findings:?}"
    );
}

fn assert_clean(src: &str, label: &str) {
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_foreign_mod_ffi(&ex_guard_audit::AuditContext::new(&parsed).with_skip_cfg_test(true));
    assert!(
        findings.is_empty(),
        "case `{label}` must produce 0 findings, got: {findings:?}"
    );
}

fn test_panicking_math_methods_rejected() {
    let cases = [
        (
            "wrapping_div",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.wrapping_div(b) }",
        ),
        (
            "wrapping_rem",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.wrapping_rem(b) }",
        ),
        (
            "wrapping_div_euclid",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.wrapping_div_euclid(b) }",
        ),
        (
            "wrapping_rem_euclid",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.wrapping_rem_euclid(b) }",
        ),
        (
            "overflowing_div",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.overflowing_div(b).0 }",
        ),
        (
            "overflowing_rem",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.overflowing_rem(b).0 }",
        ),
        (
            "overflowing_div_euclid",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.overflowing_div_euclid(b).0 }",
        ),
        (
            "overflowing_rem_euclid",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.overflowing_rem_euclid(b).0 }",
        ),
        (
            "saturating_div",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.saturating_div(b) }",
        ),
        (
            "unknown_wrapping_prefix",
            "pub extern \"C\" fn f(a: i32) -> i32 { a.wrapping_custom_panic() }",
        ),
        (
            "unknown_checked_prefix",
            "pub extern \"C\" fn f(a: i32) -> i32 { a.checked_custom_panic() }",
        ),
        (
            "unknown_saturating_prefix",
            "pub extern \"C\" fn f(a: i32) -> i32 { a.saturating_custom_panic() }",
        ),
        (
            "unknown_overflowing_prefix",
            "pub extern \"C\" fn f(a: i32) -> i32 { a.overflowing_custom_panic() }",
        ),
    ];
    for (label, src) in cases {
        assert_has_kind(src, "ffi_missing_catch_unwind", label);
    }
}

fn test_clamp_inverted_and_valid_bounds() {
    let rejected = [
        (
            "clamp_10_5",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(10, 5) }",
        ),
        (
            "clamp_neg_inverted",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(-5, -10) }",
        ),
        (
            "clamp_pos_neg",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(1, -1) }",
        ),
        (
            "clamp_float_inverted",
            "pub extern \"C\" fn f(x: f64) -> f64 { x.clamp(2.5, -1.5) }",
        ),
        (
            "clamp_f32_overflow_inf",
            "pub extern \"C\" fn f(x: f32) -> f32 { x.clamp(0.0f32, 1e100f32) }",
        ),
        (
            "clamp_non_literal",
            "pub extern \"C\" fn f(x: i32, hi: i32) -> i32 { x.clamp(0, hi) }",
        ),
        (
            "clamp_nan_path",
            "pub extern \"C\" fn f(x: f64) -> f64 { x.clamp(f64::NAN, 1.0) }",
        ),
    ];
    for (label, src) in rejected {
        assert_has_kind(src, "ffi_missing_catch_unwind", label);
    }

    let accepted = [
        (
            "clamp_0_10",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(0, 10) }",
        ),
        (
            "clamp_equal",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(5, 5) }",
        ),
        (
            "clamp_neg_ordered",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(-10, -5) }",
        ),
        (
            "clamp_neg_pos",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(-10, 5) }",
        ),
        (
            "clamp_paren_neg",
            "pub extern \"C\" fn f(x: i32) -> i32 { x.clamp(-(10), (5)) }",
        ),
        (
            "clamp_hex",
            "pub extern \"C\" fn f(x: u32) -> u32 { x.clamp(0x10, 0xFF) }",
        ),
        (
            "clamp_float_ordered",
            "pub extern \"C\" fn f(x: f64) -> f64 { x.clamp(-1.5, 2.5) }",
        ),
        (
            "clamp_f32_ordered",
            "pub extern \"C\" fn f(x: f32) -> f32 { x.clamp(-0.5f32, 0.5f32) }",
        ),
        (
            "wrapping_add",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.wrapping_add(b) }",
        ),
        (
            "checked_div",
            "pub extern \"C\" fn f(a: i32, b: i32) -> i32 { a.checked_div(b).unwrap_or(0) }",
        ),
        (
            "saturating_sub",
            "pub extern \"C\" fn f(a: u32, b: u32) -> u32 { a.saturating_sub(b) }",
        ),
        (
            "overflowing_mul",
            "pub extern \"C\" fn f(a: u32, b: u32) -> u32 { a.overflowing_mul(b).0 }",
        ),
    ];
    for (label, src) in accepted {
        assert_clean(src, label);
    }
}

fn test_option_npo_recursive_alias_validation() {
    let rejected = [
        (
            "option_alias_i32",
            r#"
                type MyInt = i32;
                pub extern "C" fn f(x: Option<MyInt>) -> i32 { let _ = x; 0 }
            "#,
        ),
        (
            "option_nested_alias_chain_i32",
            r#"
                type L1 = i32;
                type L2 = L1;
                type L3 = (L2);
                pub extern "C" fn f(x: Option<L3>) -> i32 { let _ = x; 0 }
            "#,
        ),
        (
            "option_paren_alias_i32",
            r#"
                type MyInt = i32;
                pub extern "C" fn f(x: Option<(MyInt)>) -> i32 { let _ = x; 0 }
            "#,
        ),
        (
            "option_cyclic_alias",
            r#"
                type CycleA = CycleB;
                type CycleB = CycleA;
                pub extern "C" fn f(x: Option<CycleA>) -> i32 { let _ = x; 0 }
            "#,
        ),
        (
            "option_repr_c_struct_alias",
            r#"
                #[repr(C)]
                pub struct Pair { a: i32, b: i32 }
                type PairAlias = Pair;
                pub extern "C" fn f(x: Option<PairAlias>) -> i32 { let _ = x; 0 }
            "#,
        ),
        (
            "option_nonnull_slice",
            r#"
                use core::ptr::NonNull;
                pub extern "C" fn f(x: Option<NonNull<[u8]>>) -> i32 { let _ = x; 0 }
            "#,
        ),
        (
            "option_ref_slice",
            r#"
                pub extern "C" fn f(x: Option<&'static [u8]>) -> i32 { let _ = x; 0 }
            "#,
        ),
    ];
    for (label, src) in rejected {
        assert_has_kind(src, "ffi_non_repr_c_type", label);
    }

    let accepted = [
        (
            "option_alias_cb",
            r#"
                type MyCb = extern "C" fn();
                pub extern "C" fn f(cb: Option<MyCb>) -> i32 { let _ = cb; 0 }
            "#,
        ),
        (
            "option_nested_paren_cb",
            r#"
                type Cb1 = extern "C-unwind" fn(i32) -> i32;
                type Cb2 = (Cb1);
                pub extern "C" fn f(cb: Option<(Cb2)>) -> i32 { let _ = cb; 0 }
            "#,
        ),
        (
            "option_alias_nonnull_u8",
            r#"
                use core::ptr::NonNull;
                type PtrU8 = NonNull<u8>;
                pub extern "C" fn f(p: Option<PtrU8>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "option_ref_u8",
            r#"
                pub extern "C" fn f(p: Option<&'static u8>) -> i32 { let _ = p; 0 }
            "#,
        ),
    ];
    for (label, src) in accepted {
        assert_clean(src, label);
    }
}

fn test_nonnull_thin_pointee_validation() {
    let rejected = [
        (
            "nonnull_slice",
            r#"
                pub extern "C" fn f(p: core::ptr::NonNull<[u8]>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_str",
            r#"
                use core::ptr::NonNull;
                pub extern "C" fn f(p: NonNull<str>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_dyn_send",
            r#"
                use core::ptr::NonNull;
                pub extern "C" fn f(p: NonNull<dyn Send>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_impl_send",
            r#"
                use core::ptr::NonNull;
                pub extern "C" fn f(p: NonNull<impl Send>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_string",
            r#"
                use core::ptr::NonNull;
                pub extern "C" fn f(p: NonNull<String>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_aliased_slice",
            r#"
                use core::ptr::NonNull;
                type Bytes = [u8];
                pub extern "C" fn f(p: NonNull<Bytes>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_paren_slice",
            r#"
                use core::ptr::NonNull;
                pub extern "C" fn f(p: NonNull<([u8])>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_non_repr_c_struct",
            r#"
                use core::ptr::NonNull;
                struct RustOnly { x: u32 }
                pub extern "C" fn f(p: NonNull<RustOnly>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_missing_generic",
            r#"
                pub extern "C" fn f(p: NonNull) -> i32 { let _ = p; 0 }
            "#,
        ),
    ];
    for (label, src) in rejected {
        assert_has_kind(src, "ffi_non_repr_c_type", label);
    }

    let accepted = [
        (
            "nonnull_u8",
            r#"
                use core::ptr::NonNull;
                pub extern "C" fn f(p: NonNull<u8>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_c_void",
            r#"
                use core::ffi::c_void;
                use core::ptr::NonNull;
                pub extern "C" fn f(p: NonNull<c_void>) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nonnull_repr_c_struct",
            r#"
                use core::ptr::NonNull;
                #[repr(C)]
                pub struct Ctx { pub id: u32 }
                pub extern "C" fn f(p: NonNull<Ctx>) -> i32 { let _ = p; 0 }
            "#,
        ),
    ];
    for (label, src) in accepted {
        assert_clean(src, label);
    }
}

fn test_fail_closed_layout_inbound_and_impl_trait_checks() {
    let rejected_type_cases = [
        (
            "inbound_string_and_vec",
            r#"
                unsafe extern "C" {
                    fn c_take_string(s: String, v: Vec<u8>) -> i32;
                }
            "#,
        ),
        (
            "inbound_static_non_ffi",
            r#"
                unsafe extern "C" {
                    static BAD_GLOBAL: std::sync::Mutex<u32>;
                }
            "#,
        ),
        (
            "outbound_mutex_rwlock_refcell",
            r#"
                pub extern "C" fn take_mutex(m: std::sync::Mutex<u32>) -> i32 { let _ = m; 0 }
            "#,
        ),
        (
            "outbound_rwlock",
            r#"
                pub extern "C" fn take_rw(m: std::sync::RwLock<u32>) -> i32 { let _ = m; 0 }
            "#,
        ),
        (
            "outbound_refcell",
            r#"
                pub extern "C" fn take_rc(m: core::cell::RefCell<u32>) -> i32 { let _ = m; 0 }
            "#,
        ),
        (
            "repr_c_struct_with_string_field",
            r#"
                #[repr(C)]
                pub struct BadPacket { pub id: u32, pub name: String }
                pub extern "C" fn send(p: BadPacket) -> i32 { let _ = p; 0 }
            "#,
        ),
        (
            "nested_repr_c_with_mutex",
            r#"
                #[repr(C)]
                pub struct Inner { lock: std::sync::Mutex<u32> }
                #[repr(C)]
                pub struct Outer { inner: Inner }
                pub extern "C" fn send(o: Outer) -> i32 { let _ = o; 0 }
            "#,
        ),
        (
            "impl_extern_c_non_ffi_type",
            r#"
                pub struct Bridge;
                impl Bridge {
                    pub extern "C" fn bad(m: std::sync::Mutex<u32>) -> i32 { let _ = m; 0 }
                }
            "#,
        ),
        (
            "trait_extern_c_non_ffi_type",
            r#"
                pub trait BridgeTrait {
                    extern "C" fn bad(s: String) -> i32;
                }
            "#,
        ),
    ];
    for (label, src) in rejected_type_cases {
        assert_has_kind(src, "ffi_non_repr_c_type", label);
    }

    let accepted = [
        (
            "valid_repr_c_with_opaque_ptr",
            r#"
                #[repr(C)]
                pub struct OpaqueHandle { _private: [u8; 0] }
                #[repr(C)]
                pub struct ValidPacket {
                    pub id: u32,
                    pub flags: [u8; 4],
                    pub ctx: *mut OpaqueHandle,
                }
                unsafe extern "C" {
                    fn c_process(pkt: ValidPacket, raw: *const core::ffi::c_void) -> i32;
                }
                pub extern "C" fn rust_export(pkt: ValidPacket) -> u32 { pkt.id }
            "#,
        ),
        (
            "valid_self_referential_ptr_struct",
            r#"
                #[repr(C)]
                pub struct Node { pub val: i32, pub next: *mut Node }
                pub extern "C" fn head_val(n: Node) -> i32 { n.val }
            "#,
        ),
    ];
    for (label, src) in accepted {
        assert_clean(src, label);
    }
}

pub fn run() {
    test_panicking_math_methods_rejected();
    test_clamp_inverted_and_valid_bounds();
    test_option_npo_recursive_alias_validation();
    test_nonnull_thin_pointee_validation();
    test_fail_closed_layout_inbound_and_impl_trait_checks();
}
