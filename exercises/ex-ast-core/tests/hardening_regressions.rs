#![forbid(unsafe_code)]

use ex_ast_core::ast::ParsedSource;
use ex_ast_core::safety::{
    audit_safe_unsafe_fn_trampolines_for_parsed,
    audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg,
};

#[test]
fn trampoline_resolves_cross_module_two_hop_unsafe_fn_alias() {
    let src = r#"
mod inner {
    pub type RawOp = unsafe fn(*mut u8);
    pub type WrappedOp = RawOp;
}

pub fn call_via_alias(f: inner::WrappedOp, p: *mut u8) {
    unsafe { f(p); }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust source");
    let findings = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed);
    assert!(
        findings.iter().any(|f| f.detail.contains("call_via_alias")),
        "expected cross-module two-hop unsafe fn alias trampoline finding, got: {findings:?}"
    );
}

#[test]
fn trampoline_detects_macro_generated_and_enclosing_generic_wrappers() {
    let src = r#"
macro_rules! make_trampoline {
    ($name:ident) => {
        pub fn $name(f: unsafe fn()) {
            unsafe { f(); }
        }
    };
}

make_trampoline!(generated_trampoline);

pub struct Runner<F>(pub F);

impl<F: FnOnce()> Runner<F> {
    pub fn run_unchecked(&self, f: unsafe fn()) {
        unsafe { f(); }
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("valid Rust source");
    let findings = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed);
    assert!(
        findings
            .iter()
            .any(|f| f.detail.contains("generated_trampoline")),
        "expected macro-generated trampoline finding, got: {findings:?}"
    );
    assert!(
        findings.iter().any(|f| f.detail.contains("run_unchecked")),
        "expected impl trampoline finding, got: {findings:?}"
    );
}

#[test]
fn trampoline_honors_skip_cfg_test() {
    let src = r#"
#[cfg(test)]
mod tests {
    pub fn test_trampoline(f: unsafe fn()) {
        unsafe { f(); }
    }
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(src).expect("valid Rust source");
    let with_tests = audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(&parsed, false);
    assert!(
        with_tests
            .iter()
            .any(|f| f.detail.contains("test_trampoline")),
        "expected finding when skip_cfg_test=false, got: {with_tests:?}"
    );
    let skipped = audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(&parsed, true);
    assert!(
        skipped.is_empty(),
        "expected no findings when skip_cfg_test=true, got: {skipped:?}"
    );
}

#[test]
fn trampoline_handles_recursive_tt_muncher_and_mutual_macro_recursion() {
    let kv_spec_src = r#"
#[macro_export]
macro_rules! kv_spec {
    (@munch $out:ident;) => {};
    (@munch $out:ident; flag $key:ident; $($rest:tt)*) => {
        kv_spec!(@munch $out; set $key = true; $($rest)*);
    };
    (@munch $out:ident; set $key:ident = $val:expr; $($rest:tt)*) => {
        $out.push((stringify!($key), ($val).to_string()));
        kv_spec!(@munch $out; $($rest)*);
    };
    ($($tokens:tt)*) => {{
        let mut entries = Vec::new();
        kv_spec!(@munch entries; $($tokens)*);
        entries
    }};
}
"#;
    let parsed = ParsedSource::parse(kv_spec_src).expect("parse kv_spec");
    let findings = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed);
    assert!(
        findings.is_empty(),
        "recursive TT muncher must not overflow or false-positive, got: {findings:?}"
    );

    let mutual_src = r#"
macro_rules! ping {
    ($x:tt) => { pong!($x); };
}
macro_rules! pong {
    ($x:tt) => { ping!($x); };
}
macro_rules! outer_wrap {
    ($name:ident) => { inner_emit!($name); };
}
macro_rules! inner_emit {
    ($name:ident) => {
        pub fn $name(f: unsafe fn()) {
            unsafe { f(); }
        }
    };
}
outer_wrap!(nested_macro_trampoline);
"#;
    let parsed_mutual = ParsedSource::parse(mutual_src).expect("parse mutual");
    let mutual_findings = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed_mutual);
    assert!(
        mutual_findings
            .iter()
            .any(|f| f.detail.contains("nested_macro_trampoline")),
        "expected nested non-recursive macro trampoline finding, got: {mutual_findings:?}"
    );
}

#[test]
fn trampoline_catches_impl_and_trait_macros_and_skips_cfg_any() {
    let impl_macro = r#"
macro_rules! gen_trampoline {
    () => {
        pub fn bad_impl_trampoline(f: unsafe fn()) {
            unsafe { f(); }
        }
    };
}
pub struct S;
impl S {
    gen_trampoline!();
}
"#;
    let parsed_impl = ParsedSource::parse(impl_macro).expect("parse impl macro");
    let impl_findings = audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(&parsed_impl, true);
    assert!(
        impl_findings
            .iter()
            .any(|f| f.detail.contains("bad_impl_trampoline")),
        "expected ImplItem::Macro trampoline finding, got: {impl_findings:?}"
    );

    let trait_macro = r#"
macro_rules! gen_trait_trampoline {
    () => {
        fn bad_trait_trampoline(f: unsafe fn()) {
            unsafe { f(); }
        }
    };
}
pub trait T {
    gen_trait_trampoline!();
}
"#;
    let parsed_trait = ParsedSource::parse(trait_macro).expect("parse trait macro");
    let trait_findings = audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(&parsed_trait, true);
    assert!(
        trait_findings
            .iter()
            .any(|f| f.detail.contains("bad_trait_trampoline")),
        "expected TraitItem::Macro trampoline finding, got: {trait_findings:?}"
    );

    let dead_cfg = r#"
#[cfg(any())]
pub fn dead_trampoline(f: unsafe fn()) {
    unsafe { f(); }
}
"#;
    let parsed_dead = ParsedSource::parse(dead_cfg).expect("parse dead cfg");
    let dead_findings = audit_safe_unsafe_fn_trampolines_for_parsed_with_cfg(&parsed_dead, true);
    assert!(
        dead_findings.is_empty(),
        "#[cfg(any())] dead code must not produce trampoline findings, got: {dead_findings:?}"
    );
}

#[test]
fn type_resolver_expands_macro_generated_and_local_aliases_and_strips_raw_mod() {
    use ex_ast_core::ast::{ItemWalkOptions, walk_expanded_items};
    use std::collections::HashSet;

    let src = r#"
macro_rules! def_alias {
    () => {
        type MacroSecret = String;
    };
}
def_alias!();

mod r#type {
    pub fn f() {
        type LocalAlias = String;
        let _: LocalAlias = String::new();
    }
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let resolver = parsed.local_type_resolver();
    let ty_macro: syn::Type = syn::parse_str("MacroSecret").expect("parse type");
    let mut visiting = HashSet::new();
    let resolved = resolver.resolve_alias_type_in_scope(&ty_macro, &[], &mut visiting);
    assert!(
        resolved.is_some(),
        "expected macro-generated type alias `MacroSecret` to resolve"
    );

    let ty_local: syn::Type = syn::parse_str("LocalAlias").expect("parse local type");
    let mut visiting2 = HashSet::new();
    let resolved_local =
        resolver.resolve_alias_type_in_scope(&ty_local, &["type".to_owned()], &mut visiting2);
    assert!(
        resolved_local.is_some(),
        "expected fn-local type alias `LocalAlias` inside `mod r#type` to resolve"
    );

    let mut seen_mod_paths = Vec::new();
    walk_expanded_items(&parsed, ItemWalkOptions::default(), &mut |item, ctx| {
        if let syn::Item::Fn(f) = item
            && f.sig.ident == "f"
        {
            seen_mod_paths.push(ctx.mod_path.to_vec());
        }
    });
    assert_eq!(
        seen_mod_paths,
        vec![vec!["type".to_owned()]],
        "mod_dir_stack must normalize `r#type` to `type`"
    );
}
