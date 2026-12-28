#![forbid(unsafe_code)]

use ex_ast_core::ParsedSource;
use ex_ast_core::secret_taxonomy::{
    is_secret_field_name, is_token_issuer_fn_name, is_token_issuer_impl_type,
    is_token_issuer_method_name,
};
use ex_ast_core::shared::{
    contains_ascii_case_insensitive, ident_eq_raw, ident_in_raw, last_type_ident, pat_single_ident,
    strip_raw_ident_str, unwrap_expr, unwrap_type_parens_groups,
};
use rl_alloc_counter::{AllocDelta, CountingAllocator};

#[global_allocator]
static ALLOC: CountingAllocator = CountingAllocator::new();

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

    let secret_hit = ALLOC.assert_zero_allocs("is_secret_field_name(secret)", || {
        is_secret_field_name("password_hash")
            && is_secret_field_name("csrf_token")
            && is_secret_field_name("session_id")
            && is_secret_field_name("session_token")
    });
    assert!(secret_hit);
    let non_secret_hit = ALLOC.assert_zero_allocs("is_secret_field_name(non_secret)", || {
        !is_secret_field_name("public_key")
            && !is_secret_field_name("key_id")
            && !is_secret_field_name("token_type")
            && !is_secret_field_name("hash_alg")
            && !is_secret_field_name("session_ttl")
    });
    assert!(non_secret_hit);
    let issuer_hit = ALLOC.assert_zero_allocs("secret_taxonomy issuer helpers", || {
        is_token_issuer_fn_name("create_session")
            && !is_token_issuer_fn_name("create_user")
            && is_token_issuer_impl_type("SessionManager")
            && is_token_issuer_method_name("create_session")
    });
    assert!(issuer_hit);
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

#[cfg(feature = "verifier-audit")]
fn check_verifier_audit(parsed: &ParsedSource) {
    let findings =
        ALLOC.assert_max_allocs("audit_parsed_verifiers", AllocDelta::new(160, 24), || {
            ex_ast_core::audit_parsed_verifiers(parsed)
        });
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[cfg(feature = "safety")]
fn check_trampoline_audit() {
    let trampoline_sample = r#"
        pub mod outer {
            pub trait Ops<T> {
                fn apply(&self, v: T) -> T;
            }
            pub struct Boxed<T>(T);
            impl<T> Ops<T> for Boxed<T> {
                fn apply(&self, v: T) -> T {
                    fn inner_helper<U>(u: U) -> U { u }
                    inner_helper(v)
                }
            }
            impl<T> Boxed<T> {
                pub fn wrap(v: T) -> Self { Self(v) }
            }
        }
    "#;
    let trampoline_parsed =
        ParsedSource::parse(trampoline_sample).expect("parse trampoline_sample");
    let trampoline_findings = ALLOC.assert_max_allocs(
        "audit_safe_unsafe_fn_trampolines_for_parsed",
        AllocDelta::new(96, 8),
        || ex_ast_core::safety::audit_safe_unsafe_fn_trampolines_for_parsed(&trampoline_parsed),
    );
    assert!(
        trampoline_findings.is_empty(),
        "unexpected trampoline findings: {trampoline_findings:?}"
    );
}

fn main() {
    check_shared_ident_and_taxonomy();
    check_ast_unwrappers();
    let _parsed = check_parsed_and_type_resolver();

    #[cfg(feature = "verifier-audit")]
    check_verifier_audit(&_parsed);

    #[cfg(feature = "safety")]
    check_trampoline_audit();

    println!("ex-ast-core allocation_budgets: all checks passed.");
}
