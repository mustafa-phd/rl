#[allow(unused_imports)]
use ex_guard_kit::{
    DrillContract, DrillSuite, ParsedBlock, ParsedSource, VerifierAuditKind,
    assert_guard_rejects_bypasses, audit_parsed_verifiers, audit_verifier_sealing,
    check_safety_comments_for_unsafe_blocks, check_verifier_sealing,
};

fn test_l1_l3_struct_borrowed_and_field_helpers() {
    // 1) struct_has_borrowed_fields_with_lifetime: إيجابي وسلبي وحماية من الخداع
    for valid in [
        "struct HeaderView<'a> { key: &'a str, value: &'a str }",
        "struct HeaderView<'hdr> { key: &'hdr str, value: &'hdr str }",
        "struct HeaderView<'k, 'v> { key: &'k str, value: &'v str }",
        "struct HeaderView<'a> { key: &'a std::primitive::str, value: &'a str }",
    ] {
        let p = ParsedSource::parse(valid).unwrap();
        assert!(
            p.struct_has_borrowed_fields_with_lifetime("HeaderView", &["key", "value"], "str"),
            "valid borrowed HeaderView must pass: {valid}"
        );
    }

    for invalid in [
        "struct HeaderView { key: String, value: String }",
        "struct HeaderView<'a> { key: String, value: &'a str }",
        "struct HeaderView<'a> { key: &'static str, value: &'a str }",
        "struct HeaderView { key: &str, value: &str }",
        "struct HeaderView<'a> { key: &'a str }",
        "mod decoy { struct HeaderView { key: String, value: String } } struct HeaderView<'a> { key: &'a str, value: &'a str }",
        "#[cfg(test)] struct HeaderView<'a> { key: &'a str, value: &'a str }",
        "// struct HeaderView<'a> { key: &'a str, value: &'a str }\nfn f() { let _ = \"HeaderView\"; }",
    ] {
        let p = ParsedSource::parse(invalid).unwrap();
        assert!(
            !p.struct_has_borrowed_fields_with_lifetime("HeaderView", &["key", "value"], "str"),
            "invalid HeaderView must be rejected: {invalid}"
        );
    }

    // 2) struct_has_field_referencing_ident: حقول مسماة وصفية ورفض الوحدات المفرغة والـ decoy
    for (src, struct_name, ident) in [
        (
            "pub struct LocalOnly(pub std::rc::Rc<u8>);",
            "LocalOnly",
            "Rc",
        ),
        ("pub struct LocalOnly { inner: Rc<u8> }", "LocalOnly", "Rc"),
        (
            "pub struct Ticket<S> { id: u64, _m: PhantomData<fn() -> S> }",
            "Ticket",
            "PhantomData",
        ),
        (
            "pub struct Ticket<S>(u64, core::marker::PhantomData<fn() -> S>);",
            "Ticket",
            "PhantomData",
        ),
    ] {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            p.struct_has_field_referencing_ident(struct_name, ident),
            "valid struct `{struct_name}` referencing `{ident}` must pass: {src}"
        );
    }

    for (src, struct_name, ident) in [
        (
            "pub struct LocalOnly; fn unused() { let _ = Rc::new(0u8); }",
            "LocalOnly",
            "Rc",
        ),
        ("pub struct LocalOnly { rc: u8 }", "LocalOnly", "Rc"),
        (
            "mod decoy { pub struct LocalOnly; } pub struct LocalOnly(pub Rc<u8>);",
            "LocalOnly",
            "Rc",
        ),
        (
            "#[cfg(test)] pub struct LocalOnly(pub Rc<u8>);",
            "LocalOnly",
            "Rc",
        ),
        (
            "pub struct Ticket<S> { id: u64 } fn unused() { let _ = PhantomData::<u8>; }",
            "Ticket",
            "PhantomData",
        ),
    ] {
        let p = ParsedSource::parse(src).unwrap();
        assert!(
            !p.struct_has_field_referencing_ident(struct_name, ident),
            "invalid struct `{struct_name}` referencing `{ident}` must be rejected: {src}"
        );
    }
}

fn test_l1_l3_macro_arm_and_newtype_helpers() {
    // 3) macro_rules_arm_precedes_catchall: ترتيب أذرع @munch قبل الذراع الشاملة ووجود stringify!
    let valid_macro = r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; ) => {};
            ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
                $out.push((stringify!($job), 0));
                cron_tasks!(@munch $out; $($rest)*);
            };
            ( $($tokens:tt)* ) => {{
                let mut schedule = Vec::new();
                cron_tasks!(@munch schedule; $($tokens)*);
                schedule
            }};
        }
    "#;
    let p_valid_mac = ParsedSource::parse(valid_macro).unwrap();
    assert!(p_valid_mac.macro_rules_arm_precedes_catchall(
        "cron_tasks",
        &["@", "munch"],
        &["stringify", "!"],
    ));

    let invalid_macros = [
        // الذراع الشاملة تسبق @munch
        r#"
        macro_rules! cron_tasks {
            ( $($tokens:tt)* ) => {{ vec![("bootstrap", 0)] }};
            ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
                $out.push((stringify!($job), 0));
            };
        }
        "#,
        // ذراع @munch واحدة قبل الشاملة وأخرى بعدها
        r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; ) => {};
            ( $($tokens:tt)* ) => {{ vec![] }};
            ( @munch $out:ident; once $job:ident; $($rest:tt)* ) => {
                $out.push((stringify!($job), 0));
            };
        }
        "#,
        // stringify! في الذراع الشاملة فقط وليس داخل ذراع @munch
        r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; ) => {};
            ( $($tokens:tt)* ) => {{
                let _ = stringify!(bootstrap);
                vec![]
            }};
        }
        "#,
        // بدون ذراع شاملة أصلًا
        r#"
        macro_rules! cron_tasks {
            ( @munch $out:ident; once $job:ident; ) => { $out.push((stringify!($job), 0)); };
        }
        "#,
    ];
    for sample in invalid_macros {
        let p = ParsedSource::parse(sample).unwrap();
        assert!(
            !p.macro_rules_arm_precedes_catchall(
                "cron_tasks",
                &["@", "munch"],
                &["stringify", "!"]
            ),
            "invalid macro_rules! arm ordering must be rejected: {sample}"
        );
    }

    // 4) has_local_newtype_trait_impl: بنية صفية أو مسماة تغلّف BTreeSet وتقرأ self داخل fn fmt
    for valid_newtype in [
        r#"
        struct TagList(BTreeSet<&'static str>);
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for tag in &self.0 { write!(f, "{tag}")?; }
                Ok(())
            }
        }
        "#,
        r#"
        struct TagList<'a> { tags: std::collections::BTreeSet<&'a str> }
        impl std::fmt::Display for TagList<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "{}", self.tags.len())
            }
        }
        "#,
    ] {
        let p = ParsedSource::parse(valid_newtype).unwrap();
        assert!(
            p.has_local_newtype_trait_impl("Display", "BTreeSet", "fmt"),
            "valid local newtype Display impl must pass: {valid_newtype}"
        );
    }

    for invalid_newtype in [
        // بنية وحدة فارغة مع نص ثابت
        r#"
        struct TagList;
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let _ = BTreeSet::from(["a"]);
                write!(f, "alpha | beta | gamma")
            }
        }
        "#,
        // تغلّف BTreeSet لكن fn fmt تتجاهل self (وتذكر "self" في سلسلة نصية فقط)
        r#"
        struct TagList(BTreeSet<&'static str>);
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let _ = "self";
                write!(f, "alpha | beta | gamma")
            }
        }
        "#,
        // تطبيق مباشر على النوع الأجنبي BTreeSet
        r#"
        impl fmt::Display for BTreeSet<&'static str> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                for tag in self.iter() { write!(f, "{tag}")?; }
                Ok(())
            }
        }
        "#,
        // decoy struct فارغ داخل وحدة متداخلة
        r#"
        mod decoy { struct TagList; }
        struct TagList(BTreeSet<&'static str>);
        impl fmt::Display for TagList {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}", self.0.len())
            }
        }
        "#,
    ] {
        let p = ParsedSource::parse(invalid_newtype).unwrap();
        assert!(
            !p.has_local_newtype_trait_impl("Display", "BTreeSet", "fmt"),
            "invalid newtype Display impl must be rejected: {invalid_newtype}"
        );
    }
}

fn test_macro_wrapped_unsafe_and_as_casts() {
    let macro_unsafe_no_safety = r#"
        macro_rules! run {
            ($e:expr) => { $e };
        }
        fn read_bad(p: *const u32) -> u32 {
            run!(unsafe { *p })
        }
    "#;
    let parsed = ParsedSource::parse(macro_unsafe_no_safety).unwrap();
    let body = parsed.fn_body("read_bad").unwrap();
    assert!(
        body.has_unsafe_block(),
        "has_unsafe_block must detect run!(unsafe {{ *p }})"
    );
    let safety_err = check_safety_comments_for_unsafe_blocks(macro_unsafe_no_safety)
        .expect_err("check_safety_comments_for_unsafe_blocks must reject run!(unsafe {{ *p }})");
    assert!(
        safety_err.contains("السطر 6"),
        "diagnostic must preserve exact line number of macro-wrapped unsafe, got: {safety_err}"
    );

    let macro_unsafe_with_safety = r#"
        macro_rules! run {
            ($e:expr) => { $e };
        }
        fn read_ok(p: *const u32) -> u32 {
            // SAFETY: caller guarantees valid pointer
            run!(unsafe { *p })
        }
    "#;
    assert!(
        check_safety_comments_for_unsafe_blocks(macro_unsafe_with_safety).is_ok(),
        "macro-wrapped unsafe preceded by // SAFETY: must pass"
    );

    let macro_as_cast = r#"
        macro_rules! run {
            ($e:expr) => { $e };
        }
        struct PtrWrap(*const u8);
        impl PtrWrap {
            fn addr_bad(&self) -> usize {
                run!(self.0 as usize)
            }
        }
    "#;
    let parsed_cast = ParsedSource::parse(macro_as_cast).unwrap();
    let imp = &parsed_cast.inherent_impls("PtrWrap")[0];
    assert!(
        imp.has_as_cast_to("usize"),
        "ImplQuery::has_as_cast_to must detect run!(self.0 as usize)"
    );
    assert!(
        parsed_cast
            .fn_body("addr_bad")
            .unwrap()
            .has_as_cast_to("usize"),
        "FnBody::has_as_cast_to must detect run!(self.0 as usize)"
    );

    // Custom DSL syntax that falls back to TokenTree scanning
    let dsl_macro = r#"
        fn dsl_bad(p: *const u8) -> usize {
            dsl!(mode => unsafe { *p }; cast => p as usize)
        }
    "#;
    let parsed_dsl = ParsedSource::parse(dsl_macro).unwrap();
    let dsl_body = parsed_dsl.fn_body("dsl_bad").unwrap();
    assert!(dsl_body.has_unsafe_block());
    assert!(dsl_body.has_as_cast_to("usize"));
    assert!(check_safety_comments_for_unsafe_blocks(dsl_macro).is_err());

    // Deeply nested macro tokens beyond depth 16 must terminate cleanly without stack overflow
    let deep_open = "a!(".repeat(24);
    let deep_close = ")".repeat(24);
    let deep_src = format!("fn deep() {{ {deep_open}1{deep_close}; }}");
    let deep_parsed = ParsedSource::parse(&deep_src).unwrap();
    assert!(!deep_parsed.fn_body("deep").unwrap().has_unsafe_block());
    assert!(check_safety_comments_for_unsafe_blocks(&deep_src).is_ok());
}

fn test_semantic_ast_predicates_and_literal_spoofing() {
    // 1) enum_has_variants
    let valid_enum = ParsedSource::parse(
        "pub enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }",
    )
    .unwrap();
    assert!(valid_enum.enum_has_variants(
        "FetchSite",
        &[
            "SameOrigin",
            "SameSite",
            "CrossSite",
            "NoneHeader",
            "Unknown"
        ]
    ));
    assert!(!valid_enum.enum_has_variants("FetchSite", &["SameOrigin", "MissingVariant"]));

    for lit in [
        "\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
        "r#\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"#",
        "c\"enum FetchSite { SameOrigin, SameSite, CrossSite, NoneHeader, Unknown }\"",
    ] {
        let spoof = format!("fn f() {{ let _s = {lit}; }}");
        let parsed = ParsedSource::parse(&spoof).unwrap();
        assert!(
            !parsed.enum_has_variants("FetchSite", &["SameOrigin", "Unknown"]),
            "enum_has_variants must ignore literal {lit}"
        );
    }

    // 2) has_try_operator, has_int_literal, has_int_array_literal, has_shift_by_const
    let real_fn = ParsedSource::parse(
        r#"
        fn real_ops(r: &mut String, x: u64, data: &[u8]) -> Result<usize, ()> {
            let mut state = [10, 20, 30, 40];
            let [a, b, c, d] = &mut state;
            *a += 1;
            let _ = (b, c, d);
            let _re = &mut *r;
            let _v = x << 1;
            let _w = x >> 4u8;
            let _t = data[0];
            let _u = data[7];
            let _sz = core::mem::size_of::<ShardCounter>();
            let _ch = data.chunks_exact(8);
            let (_ac, _): (&[[u8; 8]], _) = data.as_chunks::<8>();
            let _rep = [0u32; 8];
            let _q = Ok::<usize, ()>(13)?;
            assert_eq!(state, [15, 25, 28, 38]);
            assert_eq!("SessionSecret([REDACTED])", "SessionSecret([REDACTED])");
            Ok(13)
        }
        "#,
    )
    .unwrap();
    let body = real_fn.fn_body("real_ops").unwrap();
    assert!(body.has_try_operator());
    assert!(body.has_int_literal(13));
    assert!(!body.has_int_literal(999));
    assert!(body.has_shift_by_const("<<", 1));
    assert!(body.has_shift_by_const(">>", 4));
    assert!(!body.has_shift_by_const("<<", 2));
    assert!(body.contains_method_or_path_call("chunks_exact"));
    assert!(body.contains_method_or_path_call("size_of"));
    assert!(body.has_call_with_int_arg("chunks_exact", 8));
    assert!(!body.has_call_with_int_arg("chunks_exact", 4));
    assert!(body.has_call_with_const_int_generic("as_chunks", 8));
    assert!(!body.has_call_with_const_int_generic("as_chunks", 4));
    assert!(body.has_array_type_len("u8", 8));
    assert!(body.has_array_len_const(8));
    assert!(body.has_index_expr());
    assert!(body.has_index_by_int(0));
    assert!(body.has_index_by_int(7));
    assert!(!body.has_index_by_int(3));
    assert!(body.has_any_mut_reborrow());
    assert!(body.has_mut_local_binding("state"));
    assert!(!body.has_mut_local_binding("r"));
    assert!(body.has_disjoint_mut_slice_pattern("state", 2));
    assert!(!body.has_disjoint_mut_slice_pattern("other", 2));
    assert!(body.has_string_literal("SessionSecret([REDACTED])"));

    // 3) Negative literal-spoof check for "...", r#"..."#, c"..."
    let tokens_payload = concat!(
        "? 13 [10, 20, 30, 40] << 1 >> 4 size_of::<ShardCounter>() ",
        "chunks_exact(8) as_chunks::<8>() [u8; 8] x[0] x[7] &mut *r ",
        "let mut state = 1; let [a, b] = &mut state;"
    );
    for lit in [
        format!("\"{tokens_payload}\""),
        format!("r#\"{tokens_payload}\"#"),
        format!("c\"{tokens_payload}\""),
    ] {
        let spoof = format!("fn spoof() {{ let _d = {lit}; }}");
        let parsed = ParsedSource::parse(&spoof).unwrap();
        let b = parsed.fn_body("spoof").unwrap();
        assert!(!b.has_try_operator());
        assert!(!b.has_int_literal(13));
        assert!(!b.has_shift_by_const("<<", 1));
        assert!(!b.has_shift_by_const(">>", 4));
        assert!(!b.contains_method_or_path_call("size_of"));
        assert!(!b.has_call_with_int_arg("chunks_exact", 8));
        assert!(!b.has_call_with_const_int_generic("as_chunks", 8));
        assert!(!b.has_array_type_len("u8", 8));
        assert!(!b.has_array_len_const(8));
        assert!(!b.has_index_expr());
        assert!(!b.has_index_by_int(0));
        assert!(!b.has_any_mut_reborrow());
        assert!(!b.has_mut_local_binding("state"));
        assert!(!b.has_disjoint_mut_slice_pattern("state", 2));
    }
}

fn test_hrtb_fn_pointer() {
    for valid in [
        "pub fn measure(f: for<'a> fn(&'a str) -> &'a str) -> usize { f(\"ok\").len() }",
        "pub fn measure(f: Option<for<'a> fn(&'a str) -> &'a str>) -> usize { let _ = f; 0 }",
        "pub fn make() -> for<'a> fn(&'a str) -> &'a str { fn id(s: &str) -> &str { s } id }",
    ] {
        let p = ParsedSource::parse(valid).unwrap();
        let name = if valid.contains("fn make") {
            "make"
        } else {
            "measure"
        };
        let b = p.fn_body(name).unwrap();
        assert!(
            b.has_hrtb_fn_pointer(),
            "valid HRTB fn pointer must pass: {valid}"
        );
    }

    for invalid in [
        "pub fn measure<'a>(f: fn(&'a str) -> &'a str) -> usize { let _ = f; 0 }",
        "pub fn measure(f: fn(&str) -> &str) -> usize { let _ = f; 0 }",
        "pub fn measure<F: for<'a> Fn(&'a str) -> &'a str>(f: F) -> usize { f(\"ok\").len() }",
        "pub fn measure() -> usize { let _ = \"for<'a> fn(&'a str) -> &'a str\"; 0 }",
    ] {
        let p = ParsedSource::parse(invalid).unwrap();
        let b = p.fn_body("measure").unwrap();
        assert!(
            !b.has_hrtb_fn_pointer(),
            "non-HRTB or trait-bound fn must be rejected: {invalid}"
        );
    }
}

pub(super) fn run() {
    test_l1_l3_struct_borrowed_and_field_helpers();
    test_l1_l3_macro_arm_and_newtype_helpers();
    test_macro_wrapped_unsafe_and_as_casts();
    test_semantic_ast_predicates_and_literal_spoofing();
    test_hrtb_fn_pointer();
}
