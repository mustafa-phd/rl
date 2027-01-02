#![cfg(test)]
#![forbid(unsafe_code)]

use ex_ast_core::ParsedSource;
use ex_ast_core::shared::{
    contains_ascii_case_insensitive, ident_eq_raw, ident_in_raw, ident_in_string_set,
    ident_to_owned, ident_to_owned_stripped, last_type_ident, pat_single_ident, push_ident,
    push_stripped_ident, strip_raw_ident_str, unwrap_expr, unwrap_type_parens_groups,
    with_raw_ident, with_stripped_ident,
};
use rl_alloc_counter::AllocDelta;
fn check_shared_ident_and_taxonomy() {
    let matched = ALLOC.assert_zero_allocs("contains_ascii_case_insensitive", || {
        contains_ascii_case_insensitive("SecretTokenVerifier", "token")
    });
    assert!(matched);

    let stripped =
        ALLOC.assert_zero_allocs("strip_raw_ident_str", || strip_raw_ident_str("r#type"));
    assert_eq!(stripped, "type");

    let raw_ident: syn::Ident = syn::parse_str("r#type").expect("parse r#type");
    let plain_ident: syn::Ident = syn::parse_str("unwrap").expect("parse unwrap");
    let eq_ok = ALLOC.assert_zero_allocs("ident_eq_raw", || {
        ident_eq_raw(&raw_ident, "type")
            && !ident_eq_raw(&raw_ident, "other")
            && ident_eq_raw(&plain_ident, "unwrap")
    });
    assert!(eq_ok);
    let in_ok = ALLOC.assert_zero_allocs("ident_in_raw", || {
        ident_in_raw(&raw_ident, &["match", "type", "fn"])
            && ident_in_raw(&plain_ident, &["expect", "unwrap"])
            && !ident_in_raw(&plain_ident, &["ok", "err"])
    });
    assert!(in_ok);
}

fn check_ast_unwrappers() {
    let expr: syn::Expr = syn::parse_str("(&(*value))").expect("parse expr");
    let unwrapped = ALLOC.assert_zero_allocs("unwrap_expr", || unwrap_expr(&expr));
    assert!(matches!(unwrapped, syn::Expr::Path(_)));

    let pat: syn::Pat =
        syn::parse::Parser::parse_str(syn::Pat::parse_single, "(mut key)").expect("parse pat");
    let ident_info = ALLOC.assert_zero_allocs("pat_single_ident", || pat_single_ident(&pat));
    assert!(matches!(ident_info, Some((id, true)) if id == "key"));

    let ty: syn::Type = syn::parse_str("((SecretKey))").expect("parse ty");
    let inner_ty = ALLOC.assert_zero_allocs("unwrap_type_parens_groups", || {
        unwrap_type_parens_groups(&ty)
    });
    let ty_ident = ALLOC.assert_zero_allocs("last_type_ident", || last_type_ident(inner_ty));
    assert!(ty_ident.is_some_and(|id| id == "SecretKey"));
}

fn check_parsed_and_type_resolver() -> ParsedSource {
    let sample = r#"
        pub struct ApiSecret { raw_key: String }
        impl Drop for ApiSecret {
            fn drop(&mut self) {
                self.raw_key.zeroize();
            }
        }
        pub fn check(v: u32) -> u32 { v.wrapping_add(1) }
    "#;
    let parsed = ParsedSource::parse(sample).expect("parse sample");

    let has_fn = ALLOC.assert_max_allocs("ParsedSource::fn_body", AllocDelta::new(8, 2), || {
        parsed.fn_body("check").is_some()
    });
    assert!(has_fn);

    let alias_src = r#"
        type SecretAlias = String;
        type Boxed<T> = Vec<T>;
        mod inner {
            type SecretAlias = u32;
        }
    "#;
    let alias_parsed = ParsedSource::parse(alias_src).expect("parse alias_src");
    let resolver = alias_parsed.local_type_resolver();
    let root_ty: syn::Type = syn::parse_str("SecretAlias").expect("parse SecretAlias");
    let generic_ty: syn::Type = syn::parse_str("Boxed<u8>").expect("parse Boxed<u8>");
    let inner_scope = vec!["inner".to_owned()];
    let mut visiting = std::collections::HashSet::with_capacity(4);

    let non_generic_hit =
        ALLOC.assert_zero_allocs("LocalTypeResolver::resolve_alias_type(non-generic)", || {
            let res = resolver.resolve_alias_type(&root_ty, &mut visiting);
            let ok = res.is_some();
            if let Some((id, _)) = res {
                visiting.remove(&id);
            }
            ok
        });
    assert!(non_generic_hit);

    let scoped_hit = ALLOC.assert_zero_allocs(
        "LocalTypeResolver::resolve_alias_type_in_scope(non-generic)",
        || {
            let res = resolver.resolve_alias_type_in_scope(&root_ty, &inner_scope, &mut visiting);
            let ok = res.is_some();
            if let Some((id, _)) = res {
                visiting.remove(&id);
            }
            ok
        },
    );
    assert!(scoped_hit);

    let generic_hit = ALLOC.assert_max_allocs(
        "LocalTypeResolver::resolve_alias_type(generic)",
        AllocDelta::new(24, 4),
        || {
            let res = resolver.resolve_alias_type(&generic_ty, &mut visiting);
            let ok = res.is_some();
            if let Some((id, _)) = res {
                visiting.remove(&id);
            }
            ok
        },
    );
    assert!(generic_hit);

    parsed
}

fn check_stack_ident_buf_helpers() {
    let raw_ident: syn::Ident = syn::parse_str("r#type").expect("parse r#type");
    let raw_match: syn::Ident = syn::parse_str("r#match").expect("parse r#match");
    let plain_ident: syn::Ident = syn::parse_str("unwrap").expect("parse unwrap");
    let exact_128_str = "c".repeat(128);
    let exact_128_ident: syn::Ident = syn::parse_str(&exact_128_str).expect("parse 128-byte ident");

    let stripped_ok = ALLOC.assert_zero_allocs("with_stripped_ident(<=128)", || {
        with_stripped_ident(&raw_ident, |s| s == "type")
            && with_stripped_ident(&raw_match, |s| s == "match")
            && with_stripped_ident(&plain_ident, |s| s == "unwrap")
            && with_stripped_ident(&exact_128_ident, |s| s == exact_128_str)
    });
    assert!(stripped_ok);

    let raw_ok = ALLOC.assert_zero_allocs("with_raw_ident(<=128)", || {
        with_raw_ident(&raw_ident, |s| s == "r#type")
            && with_raw_ident(&raw_match, |s| s == "r#match")
            && with_raw_ident(&plain_ident, |s| s == "unwrap")
            && with_raw_ident(&exact_128_ident, |s| s == exact_128_str)
    });
    assert!(raw_ok);

    let mut set = std::collections::HashSet::with_capacity(4);
    set.insert("r#type".to_owned());
    set.insert("unwrap".to_owned());
    let set_ok = ALLOC.assert_zero_allocs("ident_in_string_set(<=128)", || {
        ident_in_string_set(&raw_ident, &set)
            && ident_in_string_set(&plain_ident, &set)
            && !ident_in_string_set(&raw_match, &set)
    });
    assert!(set_ok);

    let mut raw_buf = String::with_capacity(64);
    ALLOC.assert_zero_allocs("push_ident(pre-sized)", || {
        push_ident(&raw_ident, &mut raw_buf);
        raw_buf.push(':');
        push_ident(&plain_ident, &mut raw_buf);
    });
    assert_eq!(raw_buf, "r#type:unwrap");

    let mut stripped_buf = String::with_capacity(64);
    ALLOC.assert_zero_allocs("push_stripped_ident(pre-sized)", || {
        push_stripped_ident(&raw_ident, &mut stripped_buf);
        stripped_buf.push(':');
        push_stripped_ident(&plain_ident, &mut stripped_buf);
    });
    assert_eq!(stripped_buf, "type:unwrap");

    assert_eq!(ident_to_owned(&raw_ident), "r#type");
    assert_eq!(ident_to_owned(&plain_ident), "unwrap");
    assert_eq!(ident_to_owned_stripped(&raw_ident), "type");
    assert_eq!(ident_to_owned_stripped(&plain_ident), "unwrap");

    // Overflow fallback (>128 bytes): both plain and `r#`-prefixed identifiers.
    let long_plain_str = "a".repeat(150);
    let long_plain: syn::Ident = syn::parse_str(&long_plain_str).expect("parse >128 plain ident");
    let long_raw_body = "b".repeat(150);
    let long_raw_str = format!("r#{long_raw_body}");
    let long_raw: syn::Ident = syn::parse_str(&long_raw_str).expect("parse >128 raw ident");

    assert!(with_raw_ident(&long_plain, |s| s == long_plain_str));
    assert!(with_stripped_ident(&long_plain, |s| s == long_plain_str));
    assert!(with_raw_ident(&long_raw, |s| s == long_raw_str));
    assert!(with_stripped_ident(&long_raw, |s| s == long_raw_body));
    assert!(ident_eq_raw(&long_plain, &long_plain_str));
    assert!(ident_eq_raw(&long_raw, &long_raw_body));
    assert_eq!(ident_to_owned(&long_raw), long_raw_str);
    assert_eq!(ident_to_owned_stripped(&long_raw), long_raw_body);

    set.insert(long_raw_str.clone());
    assert!(ident_in_string_set(&long_raw, &set));
    assert!(!ident_in_string_set(&long_plain, &set));

    let mut overflow_raw_buf = String::with_capacity(200);
    push_ident(&long_raw, &mut overflow_raw_buf);
    assert_eq!(overflow_raw_buf, long_raw_str);

    let mut overflow_stripped_buf = String::with_capacity(200);
    push_stripped_ident(&long_raw, &mut overflow_stripped_buf);
    assert_eq!(overflow_stripped_buf, long_raw_body);
}

#[cfg(feature = "taint")]
fn check_taint_closure_invoke_shadowing_budget() {
    let sample = r#"
        fn apply_cb<F: FnOnce()>(cb: F) {
            let (s0, s1, s2, s3, s4, s5, s6, s7, s8, s9) = (0, 1, 2, 3, 4, 5, 6, 7, 8, 9);
            let _ = (s0, s1, s2, s3, s4, s5, s6, s7, s8, s9);
            let alias = cb;
            alias();
        }
        fn shadow_cb<F: FnOnce()>(cb: F) {
            let (s0, s1, s2, s3, s4, s5, s6, s7, cb) = (0, 1, 2, 3, 4, 5, 6, 7, || {});
            let _ = (s0, s1, s2, s3, s4, s5, s6, s7);
            cb();
        }
        pub fn driver_live() {
            apply_cb(|| {
                target_sink();
            });
        }
        pub fn driver_shadowed() {
            shadow_cb(|| {
                target_sink();
            });
        }
    "#;
    let parsed = ParsedSource::parse(sample).expect("parse closure_invoke sample");
    let live_body = parsed.fn_body("driver_live").expect("driver_live fn_body");
    let shadowed_body = parsed
        .fn_body("driver_shadowed")
        .expect("driver_shadowed fn_body");
    let (live_hit, shadowed_hit) = ALLOC.assert_max_allocs(
        "taint_closure_invoke_multi_shadow_warm",
        AllocDelta::new(256, 32),
        || {
            let live = live_body.contains_reachable_call_in_source(&parsed, "target_sink");
            let shadowed = shadowed_body.contains_reachable_call_in_source(&parsed, "target_sink");
            (live, shadowed)
        },
    );
    assert!(
        live_hit,
        "expected target_sink inside non-shadowed closure helper to be reachable"
    );
    assert!(
        !shadowed_hit,
        "expected target_sink inside shadowed closure helper to be unreachable"
    );
}

fn check_scope_stack_single_ident_budget() {
    use ex_ast_core::ast::ScopeStack;

    let syn::Stmt::Local(ident_local) =
        syn::parse_str::<syn::Stmt>("let target: u64 = 1;").expect("parse ident local")
    else {
        panic!("expected Stmt::Local");
    };
    let syn::Stmt::Local(wild_local) =
        syn::parse_str::<syn::Stmt>("let _ = 1;").expect("parse wild local")
    else {
        panic!("expected Stmt::Local");
    };

    let mut stack: ScopeStack<u64> = ScopeStack::new();
    // Pre-size internal vectors by pushing and popping a scope once so steady-state binds only
    // allocate the identifier String itself (0 temporary Vec<String> allocations).
    stack.in_scope(|s| {
        s.bind("warmup".to_owned(), 0);
    });

    ALLOC.assert_zero_allocs("ScopeStack::bind_local_with(Pat::Wild)", || {
        stack.bind_local_with(&wild_local, |_, _| 1);
    });
    ALLOC.assert_max_allocs(
        "ScopeStack::bind_local_with(Pat::Ident)",
        AllocDelta::new(1, 0),
        || {
            stack.bind_local_with(&ident_local, |_, _| 42);
        },
    );
    assert_eq!(stack.lookup_str("target"), Some(42));
}

rl_alloc_counter::allocation_budget_suite! {
    harness_main {
    check_shared_ident_and_taxonomy();
    check_stack_ident_buf_helpers();
    check_ast_unwrappers();
    check_scope_stack_single_ident_budget();
    let _parsed = check_parsed_and_type_resolver();
    #[cfg(feature = "taint")]
    check_taint_closure_invoke_shadowing_budget();

    println!("ex-ast-core allocation_budgets: all checks passed.");
}
}
