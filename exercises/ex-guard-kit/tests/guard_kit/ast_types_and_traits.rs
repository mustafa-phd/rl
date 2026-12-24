#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, TypestateAuditKind, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_typestate, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::path::PathBuf;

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

    // 2) has_unsafe_extern_safe_fn: قبول unsafe extern "C" مع safe fn (بما فيها الرؤية والسمات) ورفض غيرها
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

fn test_function_local_typestate_audit() {
    // 1. Unencapsulated generic typestate inside a function body (as produced by snippet wrapping)
    let fn_local_bad = r#"
fn __ex_guard_audit_snippet() {
    use std::marker::PhantomData;
    pub struct Draft;
    pub struct Published;
    pub struct Doc<S> {
        pub title: String,
        _state: PhantomData<S>,
    }
    impl Doc<Draft> {
        pub fn new(title: String) -> Self {
            Self { title, _state: PhantomData }
        }
    }
    let _d = Doc::<Draft>::new(String::new());
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(fn_local_bad).expect("parse fn_local_bad");
    let findings = audit_typestate(&parsed, true, true);
    let kinds: Vec<TypestateAuditKind> = findings.iter().map(|f| f.kind).collect();
    assert_eq!(findings.len(), 4, "expected 4 findings: {findings:?}");
    assert!(kinds.contains(&TypestateAuditKind::UnencapsulatedStruct));
    assert!(kinds.contains(&TypestateAuditKind::PublicField));
    assert!(kinds.contains(&TypestateAuditKind::CovariantPhantomData));
    assert!(kinds.contains(&TypestateAuditKind::UnsealedStateBound));

    // 2. Sibling `mod sealed` + `use sealed::Sealed` inside a function body satisfies
    //    `has_sealed_trait_bound`, while the function itself still does NOT count as a `mod`
    //    encapsulation boundary, and publicly constructible sealed markers are still caught.
    let fn_local_sealed_sibling = r#"
fn demo() {
    use std::marker::PhantomData;
    mod sealed {
        pub trait Sealed {}
        impl Sealed for super::Open {}
    }
    use sealed::Sealed;
    pub struct Open;
    pub struct Conn<S: Sealed> {
        id: u64,
        _state: PhantomData<fn() -> S>,
    }
    let _ = 1;
}
"#;
    let parsed_sibling = ParsedSource::parse_preserving_tests(fn_local_sealed_sibling)
        .expect("parse fn_local_sealed_sibling");
    let sibling_findings = audit_typestate(&parsed_sibling, true, true);
    let sibling_kinds: Vec<TypestateAuditKind> = sibling_findings.iter().map(|f| f.kind).collect();
    assert!(
        !sibling_kinds.contains(&TypestateAuditKind::UnsealedStateBound),
        "sibling mod sealed inside fn must satisfy has_sealed_trait_bound: {sibling_findings:?}"
    );
    assert!(
        sibling_kinds.contains(&TypestateAuditKind::UnencapsulatedStruct),
        "fn body must not count as a mod encapsulation boundary: {sibling_findings:?}"
    );
    assert!(
        sibling_kinds.contains(&TypestateAuditKind::PubliclyConstructibleMarker),
        "pub unit marker inside fn must be flagged: {sibling_findings:?}"
    );

    // 3. Properly encapsulated `mod` inside a function body passes cleanly.
    let fn_local_good = r#"
fn demo() {
    mod conn {
        use std::marker::PhantomData;
        mod sealed {
            pub trait Sealed {}
            impl Sealed for super::Open {}
        }
        pub struct Open(());
        pub struct Conn<S: sealed::Sealed> {
            id: u64,
            _state: PhantomData<fn() -> S>,
        }
    }
}
"#;
    let parsed_good =
        ParsedSource::parse_preserving_tests(fn_local_good).expect("parse fn_local_good");
    let good_findings = audit_typestate(&parsed_good, true, true);
    assert!(
        good_findings.is_empty(),
        "properly encapsulated mod inside fn must have 0 findings: {good_findings:?}"
    );

    // 4. Non-generic paired transitions inside a function body are audited.
    let fn_local_paired = r#"
fn demo() {
    pub struct RawInput {
        data: String,
    }
    pub struct ValidatedInput {
        pub data: String,
    }
    impl RawInput {
        pub fn validate(self) -> ValidatedInput {
            ValidatedInput { data: self.data }
        }
    }
}
"#;
    let parsed_paired =
        ParsedSource::parse_preserving_tests(fn_local_paired).expect("parse fn_local_paired");
    let paired_findings = audit_typestate(&parsed_paired, true, true);
    let paired_kinds: Vec<TypestateAuditKind> = paired_findings.iter().map(|f| f.kind).collect();
    assert!(
        paired_kinds.contains(&TypestateAuditKind::UnencapsulatedTransition),
        "must catch unencapsulated paired transition inside fn: {paired_findings:?}"
    );
    assert!(
        paired_kinds.contains(&TypestateAuditKind::TransitionTargetPublicField),
        "must catch public field on transition target inside fn: {paired_findings:?}"
    );
}

pub fn run() {
    test_struct_privacy_generic_calls_and_unsafe_extern_safe_fn();
    test_tuple_struct_privacy_and_reference_param_helpers();
    test_has_pub_sealed_unit_struct_universal();
    test_has_type_param_bounds_order_independent();
    test_universal_quantifiers_and_cfg_attr_derives();
    test_struct_field_type_contains_mut_ptr();
    test_require_no_std_use_rename_discard_and_local_bindings();
    test_function_local_typestate_audit();
}
