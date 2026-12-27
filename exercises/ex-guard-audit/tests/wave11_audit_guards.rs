//! اختبارات الانحدار للموجة 11 في `ex-guard-audit`:
//! سياسة `ZeroizeOnDrop` المغلقة، تظليل `catch_unwind` في FFI، وتصنيف `bail!`/`ensure!` في `main`.

use ex_guard_audit::{
    ParsedSource, audit_foreign_mod_ffi, audit_ttl_store_hygiene, extract_symbol_index,
};

#[test]
fn policy_ttl_rejects_aliased_transitive_hashmap_and_cyclic_empty_zeroize_on_drop() {
    let src = r#"
        use std::collections::HashMap;
        use zeroize::ZeroizeOnDrop;

        type RawAlias = Vec<u8>;
        pub struct AliasedHolder { buf: RawAlias }
        impl ZeroizeOnDrop for AliasedHolder {}

        pub struct RawInner { bytes: Vec<u8> }
        pub struct TransitiveOuter { inner: RawInner }
        impl ZeroizeOnDrop for TransitiveOuter {}

        pub struct MapHolder { entries: HashMap<String, Vec<u8>> }
        impl ZeroizeOnDrop for MapHolder {}

        pub struct SelfCycle { next: Option<Box<SelfCycle>> }
        impl ZeroizeOnDrop for SelfCycle {}
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_ttl_store_hygiene(&parsed);
    let flagged: Vec<&str> = findings
        .iter()
        .filter(|f| f.kind == "ttl_empty_zeroize_on_drop_without_drop")
        .map(|f| f.item_name.as_str())
        .collect();

    assert!(flagged.contains(&"AliasedHolder"), "flagged: {flagged:?}");
    assert!(flagged.contains(&"TransitiveOuter"), "flagged: {flagged:?}");
    assert!(flagged.contains(&"MapHolder"), "flagged: {flagged:?}");
    assert!(flagged.contains(&"SelfCycle"), "flagged: {flagged:?}");
}

#[test]
fn policy_ttl_accepts_known_zeroizing_and_scalar_pure_wrappers() {
    let src = r#"
        use std::marker::PhantomData;
        use std::num::NonZeroU64;
        use std::sync::Arc;
        use zeroize::ZeroizeOnDrop;

        #[derive(ZeroizeOnDrop)]
        pub struct SessionId {
            inner: SecretString,
        }

        pub struct AuthSession<S> {
            id: SessionId,
            limit: NonZeroU64,
            _state: PhantomData<fn() -> S>,
        }
        impl<S> ZeroizeOnDrop for AuthSession<S> {}

        pub struct SafeAppState {
            db: LibsqlStore,
            auth: Arc<BearerAuthenticator>,
        }
        impl ZeroizeOnDrop for SafeAppState {}

        pub enum SafeStep {
            Ready(AuthSession<()>),
            Done(SecretKeyBytes<32>),
        }
        impl ZeroizeOnDrop for SafeStep {}
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings: Vec<_> = audit_ttl_store_hygiene(&parsed)
        .into_iter()
        .filter(|f| f.kind == "ttl_empty_zeroize_on_drop_without_drop")
        .collect();
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn ffi_audit_rejects_shadowed_panic_imports_and_four_segment_std_paths() {
    let cases = [
        r#"
            use crate::fake::panic::catch_unwind;

            #[unsafe(no_mangle)]
            pub extern "C" fn bad_import() -> i32 {
                let _ = catch_unwind(|| { panic!("boom"); });
                0
            }
        "#,
        r#"
            #[unsafe(no_mangle)]
            pub extern "C" fn bad_four_seg() -> i32 {
                let _ = crate::std::panic::catch_unwind(|| { panic!("boom"); });
                0
            }
        "#,
        r#"
            use crate::std::panic::catch_unwind;

            #[unsafe(no_mangle)]
            pub extern "C" fn bad_crate_std_use() -> i32 {
                let _ = catch_unwind(|| { panic!("boom"); });
                0
            }
        "#,
    ];
    for src in cases {
        let parsed = ParsedSource::parse(src).expect("parse");
        let findings = audit_foreign_mod_ffi(&parsed);
        assert!(
            findings
                .iter()
                .any(|f| f.kind == "ffi_missing_catch_unwind"),
            "expected ffi_missing_catch_unwind for:\n{src}\ngot: {findings:?}"
        );
    }
}

#[test]
fn ffi_audit_accepts_genuine_std_panic_catch_unwind() {
    let src = r#"
        use std::panic::catch_unwind;

        #[unsafe(no_mangle)]
        pub extern "C" fn ok_imported() -> i32 {
            let _ = catch_unwind(|| { panic!("contained"); });
            0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn ok_qualified() -> i32 {
            let _ = std::panic::catch_unwind(|| { panic!("contained"); });
            0
        }

        #[unsafe(no_mangle)]
        pub extern "C" fn ok_leading_colon() -> i32 {
            let _ = ::std::panic::catch_unwind(|| { panic!("contained"); });
            0
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse");
    let findings = audit_foreign_mod_ffi(&parsed);
    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn symbol_index_marks_bail_and_ensure_main_as_fallible_but_keeps_infallible_true() {
    let bail_src = r#"
        fn main() -> anyhow::Result<()> {
            if false {
                anyhow::bail!("bad input");
            }
            Ok(())
        }
    "#;
    let ensure_src = r#"
        fn main() -> anyhow::Result<()> {
            anyhow::ensure!(1 == 1, "must hold");
            Ok(())
        }
    "#;
    let expr_bail_src = r#"
        fn main() -> anyhow::Result<()> {
            let _x: i32 = if true { 1 } else { bail!("oops") };
            Ok(())
        }
    "#;
    let infallible_src = r#"
        fn main() -> anyhow::Result<()> {
            println!("always succeeds");
            Ok(())
        }
    "#;

    for (label, src, expected) in [
        ("bail_stmt", bail_src, false),
        ("ensure_stmt", ensure_src, false),
        ("bail_expr", expr_bail_src, false),
        ("infallible_ok", infallible_src, true),
    ] {
        let parsed = ParsedSource::parse(src).expect("parse");
        let idx = extract_symbol_index(&parsed, 0);
        let main_fn = idx
            .functions
            .iter()
            .find(|f| f.name == "main")
            .expect("main fn");
        assert_eq!(
            main_fn.is_infallible_result_main, expected,
            "unexpected is_infallible_result_main for {label}"
        );
    }
}
