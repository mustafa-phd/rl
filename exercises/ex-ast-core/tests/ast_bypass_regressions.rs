//! اختبارات تراجع تغطّي ثغرات المعرّفات الخام (`r#...`) وتعريفات الأنواع داخل `macro_rules!`.

use ex_ast_core::ParsedSource;

#[test]
fn raw_identifiers_cannot_bypass_source_types_queries() {
    let src = r#"
        #[derive(Clone, Debug)]
        #[repr(C)]
        #[non_exhaustive]
        pub struct r#Secret(String);

        #[derive(Debug)]
        #[non_exhaustive]
        pub enum r#ApiError {
            r#Invalid,
        }

        #[derive(Copy, Clone)]
        pub union r#RawUnion {
            pub a: u32,
            pub b: f32,
        }

        pub struct r#Token {
            r#inner: Vec<r#Secret>,
        }

        pub struct r#ExposedToken {
            pub r#inner: *mut u8,
        }

        pub struct r#BorrowedView<'a> {
            r#slice: &'a r#Secret,
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse raw-ident sample");

    assert!(parsed.struct_has_derive("Secret", "Clone"));
    assert!(parsed.struct_has_repr("Secret", "C"));
    assert!(parsed.type_has_non_exhaustive("Secret"));
    assert!(parsed.type_has_non_exhaustive("ApiError"));
    assert!(parsed.newtype_field_is_private("Secret"));

    assert!(parsed.type_implements_or_derives("Secret", "Clone"));
    assert!(parsed.type_implements_or_derives("ApiError", "Debug"));
    assert!(parsed.type_implements_or_derives("RawUnion", "Copy"));

    assert!(parsed.struct_field_is_private("Token", "inner"));
    assert!(!parsed.struct_field_is_private("ExposedToken", "inner"));
    assert!(parsed.struct_field_type_contains_any_ident("Token", "inner", &["Secret"]));

    // queries.rs alignment
    assert!(parsed.struct_field_type_contains_mut_ptr("ExposedToken", "inner"));
    assert!(parsed.struct_has_borrowed_fields_with_lifetime("BorrowedView", &["slice"], "Secret"));
    assert!(parsed.struct_has_field_referencing_ident("Token", "Secret"));
    assert!(parsed.enum_has_variants("ApiError", &["Invalid"]));
}

#[test]
fn raw_identifier_cannot_hide_public_newtype_or_missing_non_exhaustive() {
    let bad_src = r#"
        pub struct r#Secret(pub String);
        pub enum r#ApiError { Failed }
    "#;
    let parsed = ParsedSource::parse(bad_src).expect("parse adversarial raw-ident sample");

    assert!(
        !parsed.newtype_field_is_private("Secret"),
        "r#Secret with pub field must fail newtype_field_is_private"
    );
    assert!(
        !parsed.type_has_non_exhaustive("ApiError"),
        "r#ApiError without #[non_exhaustive] must fail type_has_non_exhaustive"
    );
    assert!(
        !parsed.struct_has_derive("Secret", "Zeroize"),
        "r#Secret without derive(Zeroize) must fail struct_has_derive"
    );
}

#[test]
fn macro_rules_transcribers_emit_struct_enum_and_union_events() {
    let src = r#"
        macro_rules! gen_types {
            () => {
                #[derive(Clone, Debug)]
                pub struct Secret(String);

                #[derive(Clone)]
                pub enum ApiError {
                    Bad,
                }

                #[derive(Copy, Clone)]
                pub union RawPayload {
                    pub x: u32,
                    pub y: f32,
                }
            };
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse macro_rules concrete items");

    assert!(
        parsed.type_implements_or_derives("Secret", "Clone"),
        "struct inside macro_rules! transcriber must be detected by type_implements_or_derives"
    );
    assert!(
        parsed.struct_has_derive("Secret", "Debug"),
        "struct inside macro_rules! transcriber must be detected by struct_has_derive"
    );
    assert!(
        parsed.type_implements_or_derives("ApiError", "Clone"),
        "enum inside macro_rules! transcriber must be detected by type_implements_or_derives"
    );
    assert!(
        parsed.type_implements_or_derives("RawPayload", "Copy"),
        "union inside macro_rules! transcriber must be detected by type_implements_or_derives"
    );
}

#[test]
fn macro_rules_mixed_metavar_and_deep_nesting_stay_bounded() {
    let src = r#"
        macro_rules! gen_mixed {
            ($name:ident) => {
                pub struct $name(u8);
                #[derive(Clone)]
                pub struct ConcreteSecret(String);
            };
        }

        macro_rules! deeply_nested {
            () => {
                { { { { { { { { { { { { { { { { { { { {
                    #[derive(Clone)]
                    pub struct TooDeep(u8);
                } } } } } } } } } } } } } } } } } } } }
            };
        }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse mixed and deeply nested macro_rules");
    assert!(parsed.struct_has_derive("ConcreteSecret", "Clone"));
    assert!(parsed.type_implements_or_derives("ConcreteSecret", "Clone"));
    // Deeply nested macro beyond MAX_MACRO_RECURSION_DEPTH terminates safely without overflow.
    let _ = parsed.struct_has_derive("TooDeep", "Clone");
}
