#![cfg(test)]
#![forbid(unsafe_code)]

#[cfg(feature = "taint")]
#[path = "ast_resolver/ct_eq_bitwise_hardening.rs"]
mod ct_eq_bitwise_hardening;
#[path = "ast_resolver/generic_alias_resolution.rs"]
mod generic_alias_resolution;
#[path = "ast_resolver/macro_walker_and_closure_unwrap.rs"]
mod macro_walker_and_closure_unwrap;
#[path = "ast_resolver/raii_scope_modtable_walker.rs"]
mod raii_scope_modtable_walker;
#[cfg(feature = "quote-display")]
#[path = "ast_resolver/scope_and_generics.rs"]
mod scope_and_generics;

#[cfg(feature = "taint")]
#[test]
fn raw_ident_unsafe_method_call_detected_in_queries() {
    let src = r#"
pub fn touch(p: *mut u32) {
    unsafe { p.r#write_volatile(1); }
}
"#;
    let parsed = ex_ast_core::ParsedSource::parse(src).expect("parse");
    let body = parsed.fn_body("touch").expect("touch body");
    assert!(
        body.contains_call_in_unsafe_block("write_volatile"),
        "raw-ident method call `r#write_volatile` inside unsafe block must be detected"
    );
}

#[test]
fn raw_ident_non_executing_builtin_macro_recognized() {
    let raw_stringify: syn::Path = syn::parse_str("r#stringify").expect("parse path");
    let qualified_concat: syn::Path = syn::parse_str("core::r#concat").expect("parse path");
    let exec_macro: syn::Path = syn::parse_str("dbg").expect("parse path");
    assert!(ex_ast_core::ast::macros::is_non_executing_builtin_macro(
        &raw_stringify
    ));
    assert!(ex_ast_core::ast::macros::is_non_executing_builtin_macro(
        &qualified_concat
    ));
    assert!(!ex_ast_core::ast::macros::is_non_executing_builtin_macro(
        &exec_macro
    ));
}

#[test]
fn normalize_method_or_ufcs_call_handles_method_ufcs_and_raw_idents() {
    use ex_ast_core::ast::item_walker::normalize_method_or_ufcs_call;

    let method_expr: syn::Expr = syn::parse_str("v.r#reserve(n)").expect("parse method");
    let mc = normalize_method_or_ufcs_call(&method_expr).expect("method call");
    assert!(!mc.is_ufcs);
    assert!(mc.method_eq("reserve"));
    assert_eq!(mc.arg_len(), 1);
    assert!(mc.arg(0).is_some());

    let ufcs_expr: syn::Expr = syn::parse_str("Vec::r#reserve(&mut v, n)").expect("parse ufcs");
    let uc = normalize_method_or_ufcs_call(&ufcs_expr).expect("ufcs call");
    assert!(uc.is_ufcs);
    assert!(uc.method_in(&["reserve", "reserve_exact"]));
    assert_eq!(uc.arg_len(), 1);
    assert!(uc.arg(0).is_some());

    let qself_expr: syn::Expr =
        syn::parse_str("<Result<u64, ()>>::map_or(res, 0, |x| x)").expect("parse qself");
    let qc = normalize_method_or_ufcs_call(&qself_expr).expect("qself ufcs");
    assert!(qc.is_ufcs);
    assert!(qc.method_eq("map_or"));
    assert_eq!(qc.arg_len(), 2);

    let free_fn: syn::Expr = syn::parse_str("reserve(n)").expect("parse free fn");
    assert!(normalize_method_or_ufcs_call(&free_fn).is_none());
}

#[test]
fn macro_expanding_walker_tokens_fallback_skips_non_executing_and_visits_items() {
    use ex_ast_core::ast::{MacroExpandConfig, MacroExpandingWalker};

    struct CallRecorder {
        depth: usize,
        calls: Vec<String>,
    }

    impl MacroExpandingWalker<'_> for CallRecorder {
        type Ctx = ();

        fn macro_expand_config(&self) -> MacroExpandConfig {
            MacroExpandConfig::default()
        }

        fn macro_depth_mut(&mut self) -> &mut usize {
            &mut self.depth
        }

        fn visit_expr(&mut self, expr: &syn::Expr, (): ()) {
            if let syn::Expr::Call(ec) = expr
                && let syn::Expr::Path(ep) = ec.func.as_ref()
                && let Some(seg) = ep.path.segments.last()
            {
                self.calls.push(seg.ident.to_string());
            }
            self.walk_expr_default(expr, ());
        }

        fn visit_macro(&mut self, mac: &syn::Macro, (): ()) {
            let _ = self.walk_macro_tokens_default(mac, ());
        }
    }

    let src = r#"
pub fn f() {
    dbg!(hit_in_macro());
    let _ = r#stringify!(ignored_in_stringify());
    fn nested() { hit_in_nested_item(); }
}
"#;
    let parsed = ex_ast_core::ParsedSource::parse(src).expect("parse");
    let body = parsed.fn_body("f").expect("f body");
    let mut rec = CallRecorder {
        depth: 0,
        calls: Vec::new(),
    };
    rec.walk_block(body.block(), ());
    assert!(rec.calls.contains(&"hit_in_macro".to_owned()));
    assert!(rec.calls.contains(&"hit_in_nested_item".to_owned()));
    assert!(!rec.calls.contains(&"ignored_in_stringify".to_owned()));
}
