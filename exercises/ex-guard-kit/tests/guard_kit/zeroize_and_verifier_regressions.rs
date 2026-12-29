use ex_guard_kit::ParsedBlock;
use ex_guard_kit::ast::{
    MacroIndex, ParsedSource, block_has_non_volatile_write_to_locals_in_source,
};

fn first_fn_block(src: &str) -> (ParsedSource, syn::Block) {
    let parsed = ParsedSource::parse(src).expect("parse wave9d test source");
    let block = parsed
        .file()
        .items
        .iter()
        .find_map(|item| {
            if let syn::Item::Fn(func) = item {
                Some((*func.block).clone())
            } else {
                None
            }
        })
        .expect("expected at least one fn in test source");
    (parsed, block)
}

fn test_const_bool_lookup_survives_nested_local() {
    // 1. eval_block_tail_taint: outer `const FLAG: bool = false;` must remain visible
    //    after `let _ = 0;` inside a nested block so the dead branch is pruned.
    let dead_branch = ParsedBlock::parse(
        r#"
        const FLAG: bool = false;
        let secret = compute_tag();
        let v = {
            let _ = 0;
            if FLAG { secret } else { 1 }
        };
        if v == 1 { 1 } else { 0 }
        "#,
    )
    .expect("parse dead branch block");
    assert!(
        !dead_branch.as_body().has_short_circuit_on_secret_bindings(
            &["compute_tag"],
            &[],
            &["ct_eq"]
        ),
        "outer const FLAG=false must survive `let _ = 0;` in nested block and prune dead branch"
    );

    // Control: when FLAG is true, the live branch propagates secret taint.
    let live_branch = ParsedBlock::parse(
        r#"
        const FLAG: bool = true;
        let secret = compute_tag();
        let v = {
            let _ = 0;
            if FLAG { secret } else { 1 }
        };
        if v == 1 { 1 } else { 0 }
        "#,
    )
    .expect("parse live branch block");
    assert!(
        live_branch.as_body().has_short_circuit_on_secret_bindings(
            &["compute_tag"],
            &[],
            &["ct_eq"]
        ),
        "outer const FLAG=true must survive `let _ = 0;` in nested block and preserve secret taint"
    );

    // 2. expr_referenced_taint_must via block_has_non_volatile_write_to_locals_in_source:
    //    dead branch inside nested block with `let _ = 0;` must be pruned using outer const.
    let must_dead_src = r#"
        fn f(mut buf: [u8; 4], mut other: [u8; 4]) {
            const USE_BUF: bool = false;
            let p = {
                let _ = 0;
                if USE_BUF { &mut buf } else { &mut other }
            };
            p[0] = 0;
        }
    "#;
    let (parsed, block) = first_fn_block(must_dead_src);
    assert!(
        !block_has_non_volatile_write_to_locals_in_source(&parsed, &block, &["buf"]),
        "expr_referenced_taint_must must thread active const_bools and prune dead branch"
    );

    // 3. expr_referenced_taint_strict_ptr via FnBody::has_volatile_zeroize_in_loop:
    //    live branch inside nested block with `let _ = 0;` must be recognized using outer const.
    let strict_ptr_live_src = r#"
        fn f(buf: &mut [u8], other: &mut [u8]) {
            const USE_BUF: bool = true;
            let p = {
                let _ = 0;
                if USE_BUF { buf.as_mut_ptr() } else { other.as_mut_ptr() }
            };
            for i in 0..buf.len() {
                unsafe { core::ptr::write_volatile(p.add(i), 0); }
            }
        }
    "#;
    let parsed = ParsedSource::parse(strict_ptr_live_src).expect("parse strict_ptr test");
    let body = parsed.fn_body("f").expect("find fn f");
    assert!(
        body.has_volatile_zeroize_in_loop("buf"),
        "expr_referenced_taint_strict_ptr must thread active const_bools through nested blocks"
    );
}

fn test_macro_index_visitor_all_expr_forms() {
    let cases = [
        (
            "async block",
            r#"
                fn f() {
                    let _ = async {
                        macro_rules! m_async { ($x:expr) => { $x }; }
                        m_async!(1)
                    };
                }
            "#,
            "m_async",
        ),
        (
            "const block",
            r#"
                fn f() {
                    let _ = const {
                        macro_rules! m_const { ($x:expr) => { $x }; }
                        m_const!(1)
                    };
                }
            "#,
            "m_const",
        ),
        (
            "call argument",
            r#"
                fn f() {
                    sink({
                        macro_rules! m_call { ($x:expr) => { $x }; }
                        m_call!(1)
                    });
                }
            "#,
            "m_call",
        ),
        (
            "tuple element",
            r#"
                fn f() {
                    let _ = ({
                        macro_rules! m_tuple { ($x:expr) => { $x }; }
                        m_tuple!(1)
                    }, 2);
                }
            "#,
            "m_tuple",
        ),
        (
            "array element",
            r#"
                fn f() {
                    let _ = [{
                        macro_rules! m_array { ($x:expr) => { $x }; }
                        m_array!(1)
                    }];
                }
            "#,
            "m_array",
        ),
        (
            "struct field",
            r#"
                fn f() {
                    let _ = S {
                        a: {
                            macro_rules! m_struct { ($x:expr) => { $x }; }
                            m_struct!(1)
                        },
                    };
                }
            "#,
            "m_struct",
        ),
        (
            "return expr",
            r#"
                fn f() -> u32 {
                    return {
                        macro_rules! m_ret { ($x:expr) => { $x }; }
                        m_ret!(1)
                    };
                }
            "#,
            "m_ret",
        ),
        (
            "keyword-tagged matcher (go $x:expr)",
            r#"
                fn f(secret: u8) -> u8 {
                    macro_rules! m_kw { (go $x:expr) => { $x }; }
                    m_kw!(go secret)
                }
            "#,
            "m_kw",
        ),
    ];

    for (label, src, macro_name) in cases {
        let parsed = ParsedSource::parse(src).expect("parse macro_index test case");
        let idx = MacroIndex::from_file(parsed.file());
        assert!(
            idx.contains(macro_name),
            "MacroIndex::from_file must index `{macro_name}` inside {label}"
        );
    }

    // Also verify keyword-tagged `(go $x:expr)` expands and substitutes `$x`.
    let kw_src = r#"
        fn f(secret: u8) -> u8 {
            macro_rules! leak_kw {
                (go $x:expr) => { if $x == 0 { 1 } else { 0 } };
            }
            leak_kw!(go secret)
        }
    "#;
    let parsed = ParsedSource::parse(kw_src).expect("parse keyword-tagged macro test");
    let idx = MacroIndex::from_file(parsed.file());
    let mac: syn::Macro = syn::parse_str("leak_kw!(go secret)").expect("parse macro call");
    let streams = idx.expand_invocation_streams(&mac);
    assert!(
        !streams.is_empty(),
        "keyword-tagged macro arm `(go $x:expr)` must expand"
    );
    let rendered = streams[0].to_string();
    assert!(
        rendered.contains("secret") && !rendered.contains("$ x"),
        "expected `$x` to be substituted with `secret`, got: {rendered}"
    );
}

pub fn run() {
    test_const_bool_lookup_survives_nested_local();
    test_macro_index_visitor_all_expr_forms();
}
