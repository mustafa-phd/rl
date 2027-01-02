#![cfg(test)]
#![forbid(unsafe_code)]

#[path = "moved_ast_audit/ast_core_regressions.rs"]
mod ast_core_regressions;
#[path = "moved_ast_audit/ast_resolver_regressions.rs"]
mod ast_resolver_regressions;
#[path = "moved_ast_audit/drop_and_taxonomy_extended.rs"]
mod drop_and_taxonomy_extended;
#[path = "moved_ast_audit/drop_and_taxonomy_hardening.rs"]
mod drop_and_taxonomy_hardening;
#[path = "moved_ast_audit/drop_audit_bypasses.rs"]
mod drop_audit_bypasses;
#[path = "moved_ast_audit/drop_audit_soundness.rs"]
mod drop_audit_soundness;

use ex_ast_core::ast::ParsedSource;
use ex_guard_audit::CfgTestPolicy;
use ex_guard_audit::safety::audit_safe_unsafe_fn_trampolines_for_parsed;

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
    let findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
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
    let findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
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
    let with_tests =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
    assert!(
        with_tests
            .iter()
            .any(|f| f.detail.contains("test_trampoline")),
        "expected finding when skip_cfg_test=false, got: {with_tests:?}"
    );
    let skipped = audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::SkipTests);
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
    let findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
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
    let mutual_findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed_mutual, CfgTestPolicy::IncludeTests);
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
    let impl_findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed_impl, CfgTestPolicy::SkipTests);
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
    let trait_findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed_trait, CfgTestPolicy::SkipTests);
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
    let dead_findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed_dead, CfgTestPolicy::SkipTests);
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

fn type_has_ident(ty: &syn::Type, target: &str) -> bool {
    match ty {
        syn::Type::Path(tp) => {
            tp.qself
                .as_ref()
                .is_some_and(|qs| type_has_ident(&qs.ty, target))
                || tp.path.segments.iter().any(|seg| {
                    seg.ident == target
                        || matches!(
                            &seg.arguments,
                            syn::PathArguments::AngleBracketed(ab)
                                if ab.args.iter().any(|a| matches!(
                                    a,
                                    syn::GenericArgument::Type(t) if type_has_ident(t, target)
                                ))
                        )
                })
        }
        syn::Type::Ptr(p) => type_has_ident(&p.elem, target),
        syn::Type::Reference(r) => type_has_ident(&r.elem, target),
        syn::Type::Slice(s) => type_has_ident(&s.elem, target),
        syn::Type::Array(a) => type_has_ident(&a.elem, target),
        syn::Type::Paren(p) => type_has_ident(&p.elem, target),
        syn::Type::Group(g) => type_has_ident(&g.elem, target),
        syn::Type::Tuple(t) => t.elems.iter().any(|e| type_has_ident(e, target)),
        syn::Type::BareFn(bf) => {
            bf.inputs.iter().any(|a| type_has_ident(&a.ty, target))
                || matches!(
                    &bf.output,
                    syn::ReturnType::Type(_, r) if type_has_ident(r, target)
                )
        }
        _ => false,
    }
}

#[test]
fn alias_expansion_resolves_caller_scope_in_all_compound_arg_types() {
    use std::collections::HashSet;

    let src = r#"
mod m2 {
    type Bad = u32;
    pub type Wrap<T> = T;
}
mod m1 {
    type Bad = String;
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let resolver = parsed.local_type_resolver();
    let m1 = vec!["m1".to_owned()];

    let cases = [
        "crate::m2::Wrap<*const Bad>",
        "crate::m2::Wrap<(Bad, u8)>",
        "crate::m2::Wrap<[Bad]>",
        "crate::m2::Wrap<fn(Bad) -> Bad>",
        "crate::m2::Wrap<&Bad>",
        "crate::m2::Wrap<[Bad; 2]>",
        "crate::m2::Wrap<(Bad)>",
        "crate::m2::Wrap<Vec<Bad>>",
    ];
    for case in cases {
        let ty: syn::Type = syn::parse_str(case).expect("parse case type");
        let mut visiting = HashSet::new();
        let (_, _, expanded) = resolver
            .resolve_alias_type_in_scope_with_mod(&ty, &m1, &mut visiting)
            .unwrap_or_else(|| panic!("expected `{case}` to expand"));
        let has_string = type_has_ident(expanded.as_ref(), "String");
        let has_u32 = type_has_ident(expanded.as_ref(), "u32");
        assert!(
            has_string && !has_u32,
            "`{case}` must resolve `Bad` in caller scope `m1` to `String` (not `u32`)"
        );
    }
}

#[test]
fn trampoline_catches_constraint_qself_def_mod_and_impl_header_paths() {
    let src = r#"
mod inner {
    type RawOp = unsafe fn();
    pub type WrappedAlias = (RawOp,);
    pub struct WrappedStruct(RawOp);
}

pub trait Carrier {
    type Item;
}

pub fn via_constraint(_c: impl Carrier<Item: Into<unsafe fn()>>) {}

pub fn via_qself_alias(_t: <inner::WrappedAlias as core::ops::Deref>::Target) {}

pub fn via_qself_struct(_t: <inner::WrappedStruct as core::ops::Deref>::Target) {}

pub trait Exec {
    fn exec();
}

impl Exec for unsafe fn() {
    fn exec() {}
}

pub trait Runner<T> {
    fn run();
}

pub struct S;

impl Runner<unsafe fn()> for S {
    fn run() {}
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings =
        audit_safe_unsafe_fn_trampolines_for_parsed(&parsed, CfgTestPolicy::IncludeTests);
    for expected in [
        "via_constraint",
        "via_qself_alias",
        "via_qself_struct",
        "exec",
        "run",
    ] {
        assert!(
            findings.iter().any(|f| f.detail.contains(expected)),
            "expected trampoline finding for `{expected}`, got: {findings:?}"
        );
    }
}

#[test]
fn type_resolver_threads_def_mod_into_qself_matches_in_scope() {
    use std::collections::HashSet;

    let src = r#"
mod inner {
    type Secret = String;
    pub type Wrapped = Option<Secret>;
}
"#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let resolver = parsed.local_type_resolver();
    let ty: syn::Type =
        syn::parse_str("<inner::Wrapped as core::ops::Deref>::Target").expect("parse qself");
    let syn::Type::Path(tp) = ty else {
        panic!("expected TypePath");
    };
    let mut observed_mod = Vec::new();
    let matched = resolver.qself_matches_in_scope(
        &tp,
        &[],
        &mut HashSet::new(),
        &mut |inner_ty, def_mod, v| {
            observed_mod = def_mod.to_vec();
            let syn::Type::Path(itp) = inner_ty else {
                return false;
            };
            let Some(last) = itp.path.segments.last() else {
                return false;
            };
            let syn::PathArguments::AngleBracketed(ab) = &last.arguments else {
                return false;
            };
            ab.args.iter().any(|arg| {
                matches!(
                    arg,
                    syn::GenericArgument::Type(arg_ty)
                        if resolver.type_matches_resolved_in_scope(
                            arg_ty,
                            def_mod,
                            v,
                            &mut |leaf, _, _| type_has_ident(leaf, "String"),
                        )
                )
            })
        },
    );
    assert!(matched, "expected qself_matches_in_scope to resolve Secret");
    assert_eq!(observed_mod, vec!["inner".to_owned()]);
}

#[test]
fn moved_drop_and_taxonomy_suites_pass() {
    drop_audit_bypasses::run();
    drop_and_taxonomy_hardening::run();
    drop_and_taxonomy_extended::run();
    drop_audit_soundness::run();
}

#[test]
fn self_audit_rejects_synthetic_with_cfg_wrapper_and_ast_core_audit_mod() {
    use ex_guard_audit::{
        AuditContext, AuditRule, FnAuditRule, audit_ast_core_pure_kernel,
        audit_no_with_cfg_wrappers,
    };

    let bad_wrapper = ParsedSource::parse_preserving_tests(
        "pub fn audit_foo_with_cfg(_p: &str, _skip: bool) -> Vec<()> { Vec::new() }",
    )
    .expect("parse");
    let findings = FnAuditRule(audit_no_with_cfg_wrappers).run(&AuditContext::new(&bad_wrapper));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, "forbidden_with_cfg_wrapper");
    assert_eq!(findings[0].item_name, "audit_foo_with_cfg");

    let bad_kernel = ParsedSource::parse_preserving_tests(
        "pub mod ast; pub mod index; pub mod shared; pub mod safety;",
    )
    .expect("parse");
    let kfindings = FnAuditRule(audit_ast_core_pure_kernel).run(&AuditContext::new(&bad_kernel));
    assert_eq!(kfindings.len(), 1);
    assert_eq!(kfindings[0].kind, "forbidden_ast_core_audit_module");
    assert_eq!(kfindings[0].item_name, "safety");
}

#[cfg(feature = "cli")]
#[test]
fn multiplexed_ast_pass_rules_match_standalone_audits_for_both_cfg_policies() {
    use ex_guard_audit::{
        AstPassRule, AuditContext, AuthBoundaryRule, GuardHygieneExtraRule, MonotonicCounterRule,
        ParityAndBoundsRule, PlaintextAndSsrfRule, SecurityAuditFinding, audit_auth_boundary,
        audit_guard_hygiene_extra, audit_monotonic_counter_arithmetic, audit_parity_and_bounds,
        audit_plaintext_and_ssrf, run_ast_pass_rules,
    };

    let sample = r#"
use reqwest::ClientBuilder;

pub enum AuthError {
    Bad(String),
}

pub fn check_admin(is_admin: bool) -> bool {
    if is_admin {
        return true;
    }
    false
}

pub fn bad_secret_fmt(secret: &str) -> String {
    format!("sig={}", secret.len())
}

pub fn bad_counter(counter: &mut u64) {
    *counter = counter.saturating_add(1);
}

pub fn bad_unsafe_and_debug() {
    unsafe { let _ = 1; }
    let _ = format!("{:?}", "secret");
}

pub fn verify(x: &[u8]) -> bool {
    let _ = std::ptr::addr_of!(x);
    false
}

#[cfg(test)]
mod tests {
    pub fn test_only_counter(c: &mut u64) {
        *c = c.wrapping_add(1);
    }
    pub fn test_only_unsafe() {
        unsafe { let _ = 2; }
    }
}
"#;
    let parsed = ParsedSource::parse_preserving_tests(sample).expect("parse sample");
    let rules: &[&'static dyn AstPassRule] = &[
        &AuthBoundaryRule,
        &GuardHygieneExtraRule,
        &MonotonicCounterRule,
        &ParityAndBoundsRule,
        &PlaintextAndSsrfRule,
    ];

    let sort_key = |f: &SecurityAuditFinding| {
        (
            f.audit,
            f.kind,
            f.line,
            f.item_name.clone(),
            f.detail.clone(),
        )
    };

    for policy in [CfgTestPolicy::IncludeTests, CfgTestPolicy::SkipTests] {
        let ctx = AuditContext::with_cfg(&parsed, policy);
        let mut multiplexed = run_ast_pass_rules(&ctx, rules);
        let mut standalone = Vec::new();
        standalone.extend(audit_auth_boundary(&ctx));
        standalone.extend(audit_guard_hygiene_extra(&ctx));
        standalone.extend(audit_monotonic_counter_arithmetic(&ctx));
        standalone.extend(audit_parity_and_bounds(&ctx));
        standalone.extend(audit_plaintext_and_ssrf(&ctx));

        multiplexed.sort_by_key(sort_key);
        standalone.sort_by_key(sort_key);
        assert_eq!(
            multiplexed, standalone,
            "multiplexed AstPassRule output diverged from standalone audits for {policy:?}"
        );
        assert!(
            !multiplexed.is_empty(),
            "expected non-empty findings for parity test under {policy:?}"
        );
    }
}
