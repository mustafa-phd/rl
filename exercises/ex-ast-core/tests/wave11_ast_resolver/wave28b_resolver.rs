//! اختبارات انحدار Wave 28B لـ `ex-ast-core`:
//! - `LocalTypeResolver` العام (`type Alias<T> = Vec<T>`، الوسائط الافتراضية، التداخل، الدورات، `from_pub_files`)
//! - `attrs_is_false_in_prod` / `attrs_is_test_only` وقطبية `#[cfg_attr(...)]`

use std::collections::HashSet;

use ex_ast_core::ast::{ParsedSource, attrs_is_false_in_prod, attrs_is_test_only};
use ex_ast_core::shared::{LocalTypeResolver, last_type_ident};
use syn::{GenericArgument, PathArguments, Type};

fn resolved_contains_ident(resolver: &LocalTypeResolver<'_>, ty: &Type, target: &str) -> bool {
    fn walk(
        resolver: &LocalTypeResolver<'_>,
        ty: &Type,
        target: &str,
        visiting: &mut HashSet<String>,
    ) -> bool {
        resolver.type_matches_resolved(ty, visiting, &mut |inner, v| match inner {
            Type::Path(tp) => {
                if tp.path.segments.last().is_some_and(|s| s.ident == target) {
                    return true;
                }
                tp.path.segments.iter().any(|seg| match &seg.arguments {
                    PathArguments::AngleBracketed(ab) => ab.args.iter().any(|arg| match arg {
                        GenericArgument::Type(t) => walk(resolver, t, target, v),
                        _ => false,
                    }),
                    _ => false,
                })
            }
            Type::Tuple(tt) => tt.elems.iter().any(|e| walk(resolver, e, target, v)),
            Type::Reference(tr) => walk(resolver, &tr.elem, target, v),
            _ => false,
        })
    }
    let mut visiting = HashSet::new();
    walk(resolver, ty, target, &mut visiting)
}

#[test]
fn local_type_resolver_resolves_generic_aliases_and_defaults() {
    let src = r#"
        type SecretVec<T> = Vec<T>;
        type OptBytes<T = u8> = Option<SecretVec<T>>;
        type AliasChain<A, B = String> = (SecretVec<A>, B);
        struct Holder {
            a: SecretVec<u8>,
            b: OptBytes,
            c: OptBytes<u16>,
            d: AliasChain<u8>,
        }
    "#;
    let file = syn::parse_file(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(&file);

    let syn::Item::Struct(holder) = file.items.last().expect("holder") else {
        panic!("expected Holder struct");
    };
    let fields: Vec<&Type> = holder.fields.iter().map(|f| &f.ty).collect();

    let mut visiting = HashSet::new();
    let (_, resolved_a) = resolver
        .resolve_alias_type(fields[0], &mut visiting)
        .expect("SecretVec<u8> resolves");
    assert_eq!(
        last_type_ident(resolved_a.as_ref()).map(ToString::to_string),
        Some("Vec".to_string())
    );
    assert!(resolved_contains_ident(&resolver, fields[0], "Vec"));
    assert!(resolved_contains_ident(&resolver, fields[0], "u8"));

    assert!(resolved_contains_ident(&resolver, fields[1], "Option"));
    assert!(resolved_contains_ident(&resolver, fields[1], "Vec"));
    assert!(resolved_contains_ident(&resolver, fields[1], "u8"));

    assert!(resolved_contains_ident(&resolver, fields[2], "u16"));
    assert!(!resolved_contains_ident(&resolver, fields[2], "u8"));

    assert!(resolved_contains_ident(&resolver, fields[3], "String"));
    assert!(resolved_contains_ident(&resolver, fields[3], "Vec"));
}

#[test]
fn local_type_resolver_handles_generic_cycles_without_hanging() {
    let src = r#"
        type Loop<T> = Loop<T>;
        type Ping<T> = Pong<T>;
        type Pong<U> = Ping<U>;
        struct Boxed {
            x: Loop<u8>,
            y: Ping<String>,
        }
    "#;
    let file = syn::parse_file(src).expect("parse");
    let resolver = LocalTypeResolver::from_file(&file);

    let syn::Item::Struct(st) = file.items.last().expect("struct") else {
        panic!("expected struct");
    };
    for field in &st.fields {
        assert!(!resolved_contains_ident(&resolver, &field.ty, "Vec"));
    }
}

#[test]
fn local_type_resolver_from_pub_files_ignores_private_aliases() {
    let f1 = syn::parse_file(
        r#"
        pub type PubSecret<T> = Vec<T>;
        type PrivSecret<T> = Vec<T>;
        "#,
    )
    .expect("parse f1");
    let f2 = syn::parse_file(
        r#"
        pub type Wrapper = PubSecret<u8>;
        "#,
    )
    .expect("parse f2");

    let resolver = LocalTypeResolver::from_pub_files([&f1, &f2]);
    let ty_pub: Type = syn::parse_str("Wrapper").expect("ty");
    let ty_priv: Type = syn::parse_str("PrivSecret<u8>").expect("ty");

    assert!(resolved_contains_ident(&resolver, &ty_pub, "Vec"));
    assert!(!resolved_contains_ident(&resolver, &ty_priv, "Vec"));
}

#[test]
fn cfg_prod_and_test_polarity_behaves_strictly() {
    let src = r#"
        #[cfg(test)]
        fn only_test() {}

        #[cfg(not(test))]
        fn only_prod() {}

        #[cfg(all(not(test), feature = "extra"))]
        fn prod_feature() {}

        #[cfg(any(test, false))]
        fn still_test_only() {}
    "#;
    let file = syn::parse_file(src).expect("parse");
    let items: Vec<&syn::ItemFn> = file
        .items
        .iter()
        .map(|i| match i {
            syn::Item::Fn(f) => f,
            _ => panic!("expected fn"),
        })
        .collect();

    assert!(attrs_is_test_only(&items[0].attrs));
    assert!(attrs_is_false_in_prod(&items[0].attrs));

    assert!(!attrs_is_test_only(&items[1].attrs));
    assert!(!attrs_is_false_in_prod(&items[1].attrs));

    assert!(!attrs_is_test_only(&items[2].attrs));
    assert!(!attrs_is_false_in_prod(&items[2].attrs));

    assert!(attrs_is_test_only(&items[3].attrs));
    assert!(attrs_is_false_in_prod(&items[3].attrs));
}

#[test]
fn parsed_source_caches_generic_local_type_resolver() {
    let src = r#"
        type RawPtrAlias<T> = *mut T;
        fn f(_p: RawPtrAlias<u8>) {}
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let r1 = parsed.local_type_resolver();
    let r2 = parsed.local_type_resolver();
    assert!(std::ptr::eq(r1, r2));

    let ty: Type = syn::parse_str("RawPtrAlias<u8>").expect("ty");
    let mut visiting = HashSet::new();
    let (_, resolved) = r1
        .resolve_alias_type(&ty, &mut visiting)
        .expect("RawPtrAlias<u8> resolves");
    assert!(matches!(resolved.as_ref(), Type::Ptr(_)));
}
