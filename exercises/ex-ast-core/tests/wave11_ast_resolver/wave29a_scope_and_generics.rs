//! اختبارات انحدار Wave 29A لـ `ex-ast-core`:
//! - شجرة النطاقات المعجمية للأسماء المستعارة (`mod decoy` لا يطمس أسماء النطاق الخارجي)
//! - حل المعاملات الافتراضية المتسلسلة (`type Bad<T = String, U = T> = U;`)
//! - كشف الدورات على مكدس التوسيع النشط فقط (`Arr<Arr<u32>>` دون إنذار كاذب مع إيقاف الدورات الحقيقية)
//! - فك الأسماء المستعارة العامة في `type_resolves_to_primitive_alias_first` (`Flag<bool>`)

use std::collections::HashSet;

use ex_ast_core::ast::symbol_resolver::type_resolves_to_primitive_alias_first;
use ex_ast_core::shared::LocalTypeResolver;
use quote::ToTokens;
use syn::Type;

#[test]
fn lexical_scope_tree_prevents_nested_mod_alias_overwriting_outer() {
    let src = r#"
        type MyStr = String;
        mod decoy {
            pub type MyStr = u32;
            type OnlyInner = bool;
        }
    "#;
    let file = syn::parse_file(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(&file);

    let ty: Type = syn::parse_str("MyStr").expect("ty");
    let mut visiting = HashSet::new();
    let (_, root_resolved) = resolver
        .resolve_alias_type_in_scope(&ty, &[], &mut visiting)
        .expect("root MyStr resolves");
    assert_eq!(root_resolved.to_token_stream().to_string(), "String");
    visiting.clear();

    let decoy_scope = vec!["decoy".to_owned()];
    let (_, decoy_resolved) = resolver
        .resolve_alias_type_in_scope(&ty, &decoy_scope, &mut visiting)
        .expect("decoy MyStr resolves");
    assert_eq!(decoy_resolved.to_token_stream().to_string(), "u32");
    visiting.clear();

    let qual_ty: Type = syn::parse_str("decoy::MyStr").expect("qual ty");
    let (_, qual_resolved) = resolver
        .resolve_alias_type_in_scope(&qual_ty, &[], &mut visiting)
        .expect("decoy::MyStr resolves from root");
    assert_eq!(qual_resolved.to_token_stream().to_string(), "u32");
    visiting.clear();

    let super_ty: Type = syn::parse_str("super::MyStr").expect("super ty");
    let (_, super_resolved) = resolver
        .resolve_alias_type_in_scope(&super_ty, &decoy_scope, &mut visiting)
        .expect("super::MyStr resolves from decoy");
    assert_eq!(super_resolved.to_token_stream().to_string(), "String");
    visiting.clear();

    let only_inner: Type = syn::parse_str("OnlyInner").expect("inner ty");
    assert!(
        resolver
            .resolve_alias_type_in_scope(&only_inner, &[], &mut visiting)
            .is_none(),
        "nested-only alias must not leak into root scope"
    );
    assert!(
        resolver
            .resolve_alias_type_in_scope(&only_inner, &decoy_scope, &mut visiting)
            .is_some(),
        "nested-only alias resolves inside its own module"
    );
}

#[test]
fn chained_default_type_params_resolve_left_to_right() {
    let src = r#"
        type Bad<T = String, U = T> = U;
        type Triple<A = String, B = Vec<A>, C = Option<B>> = C;
    "#;
    let file = syn::parse_file(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(&file);

    let bad_default: Type = syn::parse_str("Bad").expect("ty");
    assert!(resolver.type_is_ident_resolved(&bad_default, "String", &mut HashSet::new()));

    let bad_override: Type = syn::parse_str("Bad<u32>").expect("ty");
    assert!(resolver.type_is_ident_resolved(&bad_override, "u32", &mut HashSet::new()));
    assert!(!resolver.type_is_ident_resolved(&bad_override, "String", &mut HashSet::new()));

    let triple_default: Type = syn::parse_str("Triple").expect("ty");
    let mut visiting = HashSet::new();
    let (_, expanded) = resolver
        .resolve_alias_type(&triple_default, &mut visiting)
        .expect("Triple resolves");
    assert_eq!(
        expanded.to_token_stream().to_string(),
        "Option < Vec < String > >"
    );
}

#[test]
fn active_stack_cycle_detection_allows_self_nested_args_but_stops_true_cycles() {
    let src = r#"
        type Arr<T> = [T; 2];
        type Loop<T> = [Loop<T>; 2];
    "#;
    let file = syn::parse_file(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(&file);

    let nested: Type = syn::parse_str("Arr<Arr<u32>>").expect("ty");
    let mut visiting = HashSet::new();
    let (_, expanded) = resolver
        .resolve_alias_type(&nested, &mut visiting)
        .expect("Arr<Arr<u32>> expands cleanly");
    assert_eq!(expanded.to_token_stream().to_string(), "[[u32 ; 2] ; 2]");

    let deep: Type = syn::parse_str("Arr<Arr<Arr<u32>>>").expect("ty");
    visiting.clear();
    let (_, expanded_deep) = resolver
        .resolve_alias_type(&deep, &mut visiting)
        .expect("Arr<Arr<Arr<u32>>> expands cleanly");
    assert_eq!(
        expanded_deep.to_token_stream().to_string(),
        "[[[u32 ; 2] ; 2] ; 2]"
    );

    let cyclic: Type = syn::parse_str("Loop<u32>").expect("ty");
    visiting.clear();
    let (key, first_step) = resolver
        .resolve_alias_type(&cyclic, &mut visiting)
        .expect("first step of Loop<u32>");
    let Type::Array(arr) = first_step.as_ref() else {
        panic!("expected array");
    };
    assert!(
        resolver
            .resolve_alias_type(&arr.elem, &mut visiting)
            .is_none(),
        "true recursive alias Loop<T> = [Loop<T>; 2] must abort as cycle"
    );
    visiting.remove(&key);
}

#[test]
fn primitive_alias_first_resolves_generic_aliases_and_rejects_non_matching() {
    let src = r#"
        type Flag<T> = T;
        type DefaultFlag<T = bool, U = T> = U;
        type CyclicFlag<T> = CyclicFlag<T>;
        struct bool;
    "#;
    let file = syn::parse_file(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(&file);

    let src_clean = r#"
        type Flag<T> = T;
        type DefaultFlag<T = bool, U = T> = U;
        type CyclicFlag<T> = CyclicFlag<T>;
    "#;
    let file_clean = syn::parse_file(src_clean).expect("parse");
    let resolver_clean = LocalTypeResolver::from_file(&file_clean);

    let flag_bool: Type = syn::parse_str("Flag<bool>").expect("ty");
    let flag_nested: Type = syn::parse_str("Flag<Flag<bool>>").expect("ty");
    let flag_u32: Type = syn::parse_str("Flag<u32>").expect("ty");
    let default_flag: Type = syn::parse_str("DefaultFlag").expect("ty");
    let cyclic_flag: Type = syn::parse_str("CyclicFlag<bool>").expect("ty");

    assert!(type_resolves_to_primitive_alias_first(
        &flag_bool,
        "bool",
        &resolver_clean
    ));
    assert!(type_resolves_to_primitive_alias_first(
        &flag_nested,
        "bool",
        &resolver_clean
    ));
    assert!(type_resolves_to_primitive_alias_first(
        &default_flag,
        "bool",
        &resolver_clean
    ));
    assert!(!type_resolves_to_primitive_alias_first(
        &flag_u32,
        "bool",
        &resolver_clean
    ));
    assert!(!type_resolves_to_primitive_alias_first(
        &cyclic_flag,
        "bool",
        &resolver_clean
    ));
    // Local `struct bool` still shadows primitive `bool`.
    assert!(!type_resolves_to_primitive_alias_first(
        &flag_bool, "bool", &resolver
    ));
}

#[test]
fn deep_lexical_scope_and_self_nested_pair_alias_resolve_accurately() {
    let src = r#"
        type Pair<T> = [T; 2];
        type Nested = Pair<Pair<u8>>;
        type Val = u8;
        mod a {
            type Val = u16;
            mod b {
                mod c {
                    type Val = u64;
                }
            }
        }
    "#;
    let file = syn::parse_file(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(&file);

    let nested: Type = syn::parse_str("Nested").expect("ty");
    let mut visiting = HashSet::new();
    let (k1, step1) = resolver
        .resolve_alias_type(&nested, &mut visiting)
        .expect("Nested resolves to Pair<Pair<u8>>");
    let (k2, step2) = resolver
        .resolve_alias_type(step1.as_ref(), &mut visiting)
        .expect("Pair<Pair<u8>> expands cleanly");
    assert_eq!(step2.to_token_stream().to_string(), "[[u8 ; 2] ; 2]");
    visiting.remove(&k2);
    visiting.remove(&k1);

    let val: Type = syn::parse_str("Val").expect("val");
    let path_a = ["a".to_owned()];
    let path_ab = ["a".to_owned(), "b".to_owned()];
    let path_abc = ["a".to_owned(), "b".to_owned(), "c".to_owned()];
    let path_missing = ["a".to_owned(), "nonexistent".to_owned(), "c".to_owned()];

    for (scope, expected) in [
        (&[][..], "u8"),
        (&path_a[..], "u16"),
        (&path_ab[..], "u16"),
        (&path_abc[..], "u64"),
        (&path_missing[..], "u16"),
    ] {
        visiting.clear();
        let (_, resolved) = resolver
            .resolve_alias_type_in_scope(&val, scope, &mut visiting)
            .expect("Val resolves");
        assert_eq!(resolved.to_token_stream().to_string(), expected);
    }
}

#[test]
fn scope_stack_expr_children_and_cursor_helpers_work_across_nested_scopes() {
    use std::ops::ControlFlow;

    use ex_ast_core::ast::{
        ScopeStack, any_expr_child, walk_expr_children, walk_macro_cursor_tokens,
        walk_token_stream_cursor,
    };

    // 1. ScopeStack<T> + ScopeGuard + in_scope + bind_pat + shadowing/rollback.
    let mut stack = ScopeStack::new();
    stack.bind("x".to_owned(), 1u8);
    assert_eq!(stack.lookup_str("x"), Some(1));
    {
        let mut guard = stack.push_scope();
        guard.bind("x".to_owned(), 2u8);
        guard.bind("y".to_owned(), 3u8);
        assert_eq!(guard.lookup_str("x"), Some(2));
        assert_eq!(guard.lookup_str("y"), Some(3));
    }
    assert_eq!(stack.lookup_str("x"), Some(1));
    assert_eq!(stack.lookup_str("y"), None);
    let inner_val = stack.in_scope(|s| {
        let pat: syn::Pat =
            syn::parse::Parser::parse_str(syn::Pat::parse_single, "(a, b)").expect("pat");
        s.bind_pat(&pat, 9u8);
        s.update_existing_or_bind("x", 4u8);
        (s.lookup_str("a"), s.lookup_str("x"))
    });
    assert_eq!(inner_val, (Some(9), Some(4)));
    assert_eq!(stack.lookup_str("a"), None);
    assert_eq!(stack.lookup_str("x"), Some(4));

    // 2. walk_expr_children + any_expr_child short-circuit.
    let expr: syn::Expr = syn::parse_str("foo(a, bar(b))").expect("expr");
    let mut child_count = 0usize;
    let _ = walk_expr_children(&expr, &mut |_| {
        child_count += 1;
        ControlFlow::<()>::Continue(())
    });
    assert_eq!(child_count, 3);
    assert!(any_expr_child(&expr, |c| matches!(c, syn::Expr::Call(_))));

    // 3. Streaming TokenTree cursor helpers (nested groups + short-circuit).
    let mac: syn::Macro = syn::parse_str("my_mac!(alpha, { beta, [gamma] })").expect("mac");
    let mut seen = Vec::new();
    let _ = walk_macro_cursor_tokens(&mac, |cursor| {
        if let Some((id, _)) = cursor.ident() {
            seen.push(id.to_string());
            if seen.len() == 2 {
                return ControlFlow::Break(());
            }
        }
        ControlFlow::Continue(())
    });
    assert_eq!(seen, vec!["alpha", "beta"]);

    let mut ts_idents = Vec::new();
    let _ = walk_token_stream_cursor(mac.tokens, |cursor| {
        if let Some((id, _)) = cursor.ident() {
            ts_idents.push(id.to_string());
        }
        ControlFlow::<()>::Continue(())
    });
    assert_eq!(ts_idents, vec!["alpha", "beta", "gamma"]);
}
