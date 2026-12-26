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

fn test_declarative_drill_contract_builders_part1() {
    // 1) require_pub_fn
    let pub_fn_contract = DrillContract::new("pub_fn.rs").require_pub_fn("entry_point");
    assert!(
        pub_fn_contract
            .verify("pub fn entry_point() -> u32 { 1 }")
            .is_ok()
    );
    pub_fn_contract.assert_self_checks(&[
        ("private fn", "fn entry_point() -> u32 { 1 }"),
        ("pub(crate) fn", "pub(crate) fn entry_point() -> u32 { 1 }"),
        (
            "duplicate decoy pub fn",
            "mod decoy { pub fn entry_point() -> u32 { 0 } }\npub fn entry_point() -> u32 { 1 }",
        ),
    ]);

    // 2) require_fn_sig_idents
    let sig_idents_contract = DrillContract::new("sig_idents.rs")
        .require_fn_sig_idents("handle", &["AuthToken", "Verified"]);
    assert!(
        sig_idents_contract
            .verify("pub fn handle(_tok: &AuthToken<Verified>) -> u32 { 0 }")
            .is_ok()
    );
    sig_idents_contract.assert_self_checks(&[
        (
            "missing Verified in sig (only in body)",
            "pub fn handle(_tok: &AuthToken<Unverified>) -> u32 { let _ = Verified; 0 }",
        ),
        (
            "missing AuthToken in sig",
            "pub fn handle(_tok: &Verified) -> u32 { 0 }",
        ),
        (
            "string decoy in body",
            "pub fn handle() -> u32 { let _ = \"AuthToken Verified\"; 0 }",
        ),
    ]);

    // 3) require_unsafe_attr & require_extern_abi & forbid_unsafe_in_fn
    let abi_attr_contract = DrillContract::new("abi_attr.rs")
        .require_pub_fn("xdp_entry")
        .require_extern_abi("xdp_entry", "C")
        .require_unsafe_attr("xdp_entry", "no_mangle", None)
        .require_unsafe_attr("xdp_entry", "link_section", Some(".text"))
        .forbid_unsafe_in_fn("xdp_entry");
    assert!(
        abi_attr_contract
            .verify(
                r#"
                #[unsafe(no_mangle)]
                #[unsafe(link_section = ".text")]
                pub extern "C" fn xdp_entry(ok: bool) -> u32 { if ok { 2 } else { 1 } }
                "#,
            )
            .is_ok()
    );
    abi_attr_contract.assert_self_checks(&[
        (
            "missing #[unsafe(no_mangle)]",
            r#"#[unsafe(link_section = ".text")] pub extern "C" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "wrong link_section value",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".data")] pub extern "C" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "decoy unsafe attr on sibling fn",
            r#"
            #[unsafe(no_mangle)]
            #[unsafe(link_section = ".text")]
            pub extern "C" fn decoy() -> u32 { 0 }
            pub extern "C" fn xdp_entry() -> u32 { 0 }
            "#,
        ),
        (
            "wrong extern ABI",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub extern "Rust" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "missing extern ABI",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "unsafe fn rejected by forbid_unsafe_in_fn",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub unsafe extern "C" fn xdp_entry() -> u32 { 0 }"#,
        ),
        (
            "unsafe block rejected by forbid_unsafe_in_fn",
            r#"#[unsafe(no_mangle)] #[unsafe(link_section = ".text")] pub extern "C" fn xdp_entry() -> u32 { unsafe { 0 } }"#,
        ),
    ]);

    // 4) forbid_allow_lints
    let lint_contract = DrillContract::new("lints.rs")
        .require_pub_fn("clean")
        .forbid_allow_lints(&["dead_code", "unused_variables"]);
    assert!(
        lint_contract
            .verify("pub fn clean(x: u32) -> u32 { x + 1 }")
            .is_ok()
    );
    lint_contract.assert_self_checks(&[
        (
            "outer #[allow(dead_code)]",
            "#[allow(dead_code)]\npub fn clean(x: u32) -> u32 { x }",
        ),
        (
            "inner #![expect(unused_variables)]",
            "#![expect(unused_variables)]\npub fn clean(x: u32) -> u32 { x }",
        ),
        (
            "cfg_attr allow(dead_code)",
            "#[cfg_attr(all(), allow(dead_code))]\npub fn clean(x: u32) -> u32 { x }",
        ),
    ]);
}

fn test_declarative_drill_contract_builders_part2() {
    // 5) require_struct_field_type_any
    let field_any_contract = DrillContract::new("field_any.rs").require_struct_field_type_any(
        "AppState",
        "in_flight",
        &["AtomicUsize", "Mutex", "RwLock"],
    );
    for ok_ty in ["AtomicUsize", "std::sync::Mutex<usize>", "RwLock<usize>"] {
        let src = format!("pub struct AppState {{ in_flight: {ok_ty} }}");
        assert!(
            field_any_contract.verify(&src).is_ok(),
            "expected allowed field type `{ok_ty}` to pass"
        );
    }
    field_any_contract.assert_self_checks(&[
        ("plain usize field", "pub struct AppState { in_flight: usize }"),
        (
            "wrong field name",
            "pub struct AppState { count: AtomicUsize }",
        ),
        (
            "decoy struct with AtomicUsize alongside plain AppState",
            "mod decoy { pub struct AppState { in_flight: AtomicUsize } }\npub struct AppState { in_flight: usize }",
        ),
    ]);

    // 6) require_type_param_bounds
    let bounds_contract =
        DrillContract::new("bounds.rs").require_type_param_bounds("mount", &["Send", "Sync"], true);
    for ok_sig in [
        "pub fn mount<S: Send + Sync + 'static>(s: S) -> S { s }",
        "pub fn mount<S: 'static + Sync + Send>(s: S) -> S { s }",
        "pub fn mount<S>(s: S) -> S where S: Sync + 'static + Send { s }",
    ] {
        assert!(
            bounds_contract.verify(ok_sig).is_ok(),
            "expected order-independent bounds `{ok_sig}` to pass"
        );
    }
    bounds_contract.assert_self_checks(&[
        (
            "missing 'static bound",
            "pub fn mount<S: Send + Sync>(s: S) -> S { s }",
        ),
        (
            "missing Sync bound",
            "pub fn mount<S: Send + 'static>(s: S) -> S { s }",
        ),
        ("no generic bounds", "pub fn mount<S>(s: S) -> S { s }"),
    ]);

    // 7) require_hrtb_bound & require_fn_associated_call & require_ident
    let hrtb_contract = DrillContract::new("hrtb.rs")
        .require_ident("UserRow")
        .require_hrtb_bound("fetch_one", "FromRow")
        .require_fn_associated_call("fetch_one", "T", "from_row");
    for call_expr in ["T::from_row(raw)", "<T as FromRow>::from_row(raw)"] {
        let src = format!(
            "pub struct UserRow;\npub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &str) -> Option<T> {{ {call_expr} }}"
        );
        assert!(
            hrtb_contract.verify(&src).is_ok(),
            "expected valid HRTB + associated call `{call_expr}` to pass"
        );
    }
    hrtb_contract.assert_self_checks(&[
        (
            "non-HRTB lifetime bound",
            "pub struct UserRow;\npub fn fetch_one<'a, T: FromRow<'a>>(raw: &'a str) -> Option<T> { T::from_row(raw) }",
        ),
        (
            "missing UserRow ident",
            "pub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &str) -> Option<T> { T::from_row(raw) }",
        ),
        (
            "wrong receiver type in associated call",
            "pub struct UserRow;\npub fn fetch_one<T: for<'r> FromRow<'r>>(raw: &str) -> Option<T> { Other::from_row(raw) }",
        ),
    ]);

    // 8) require_fn_attr_path, require/forbid_use_or_path_prefix, forbid_path, forbid_idents
    let path_and_attr_contract = DrillContract::new("path_attr.rs")
        .require_fn_attr_path("apply", "must_use")
        .require_use_or_path_prefix(&["core", "fmt"])
        .forbid_use_or_path_prefix(&["std", "ptr"])
        .forbid_path(&["Box", "leak"])
        .forbid_idents(&["Copy", "Clone"]);
    assert!(
        path_and_attr_contract
            .verify(
                r#"
                use core::fmt::Write;
                #[must_use = "keep state"]
                pub fn apply() -> u32 { 1 }
                "#,
            )
            .is_ok()
    );
    path_and_attr_contract.assert_self_checks(&[
        (
            "missing #[must_use]",
            "use core::fmt::Write;\npub fn apply() -> u32 { 1 }",
        ),
        (
            "missing core::fmt prefix",
            "#[must_use]\npub fn apply() -> u32 { 1 }",
        ),
        (
            "forbidden std::ptr prefix",
            "use core::fmt::Write;\nuse std::ptr;\n#[must_use]\npub fn apply() -> u32 { 1 }",
        ),
        (
            "forbidden Box::leak path",
            "use core::fmt::Write;\n#[must_use]\npub fn apply() -> u32 { let _ = Box::leak; 1 }",
        ),
        (
            "forbidden Clone ident",
            "use core::fmt::Write;\nstruct S;\nimpl Clone for S { fn clone(&self) -> Self { S } }\n#[must_use]\npub fn apply() -> u32 { 1 }",
        ),
    ]);
}

fn test_zero_clone_filtered_view_and_batch_audit() {
    // 1) FilteredAstView rejects #[cfg(not(test))] and #[cfg(test)] shadowing with zero syn::File cloning.
    let cfg_not_test = ParsedSource::parse_preserving_tests(
        "#[cfg(not(test))]\npub fn only_prod() {}\n#[cfg(test)]\npub fn only_prod() {}\n",
    )
    .expect("unnormalized parse");
    assert!(
        cfg_not_test.filtered_prod_view().is_err(),
        "filtered_prod_view must reject #[cfg(not(test))]"
    );

    let shadow_src = ParsedSource::parse_preserving_tests(
        "pub fn guarded() -> u32 { 1 }\n#[cfg(test)]\npub fn guarded() -> u32 { 2 }\n",
    )
    .expect("unnormalized parse");
    assert!(
        shadow_src.filtered_prod_view().is_err(),
        "filtered_prod_view must reject #[cfg(test)] shadowing"
    );

    let valid_with_tests = ParsedSource::parse_preserving_tests(
        r#"
mod sealed { pub trait Sealed {} }
pub trait GoodVerifier: sealed::Sealed {}
#[cfg(test)]
mod tests {
    pub trait UnsealedTestOnlyVerifier {}
    #[test]
    fn t() { let _ = Some(1).unwrap(); }
}
"#,
    )
    .expect("valid unnormalized parse");
    let view = valid_with_tests
        .filtered_prod_view()
        .expect("filtered_prod_view accepts clean prod + cfg(test) module");
    assert!(
        ex_guard_kit::audit_filtered_verifiers(&view).is_empty(),
        "audit_filtered_verifiers must ignore #[cfg(test)] items"
    );
}

pub(super) fn run() {
    test_declarative_drill_contract_builders_part1();
    test_declarative_drill_contract_builders_part2();
    test_zero_clone_filtered_view_and_batch_audit();
}
