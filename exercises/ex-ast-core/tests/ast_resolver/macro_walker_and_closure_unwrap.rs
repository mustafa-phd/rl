use ex_ast_core::ast::{
    MacroExpandConfig, MacroExpandingWalker, ParsedSource, count_calls_in_block,
    unwrap_closure_expr, unwrap_closure_expr_with_options,
};
use ex_ast_core::shared::UnwrapClosureOptions;
use syn::Expr;

struct CountingMacroWalker<'idx> {
    parsed: &'idx ParsedSource,
    config: MacroExpandConfig,
    macro_depth: usize,
    seen_calls: Vec<String>,
    scope_enters: usize,
    scope_exits: usize,
}

impl<'idx> MacroExpandingWalker<'idx> for CountingMacroWalker<'idx> {
    type Ctx = ();

    fn macro_expand_config(&self) -> MacroExpandConfig {
        self.config
    }

    fn macro_index(&self) -> Option<&'idx ex_ast_core::ast::MacroIndex> {
        Some(self.parsed.macro_index())
    }

    fn macro_depth_mut(&mut self) -> &mut usize {
        &mut self.macro_depth
    }

    fn on_scope_enter(&mut self) {
        self.scope_enters += 1;
    }

    fn on_scope_exit(&mut self) {
        self.scope_exits += 1;
    }

    fn visit_expr(&mut self, expr: &Expr, ctx: ()) {
        if let Expr::Call(call) = expr
            && let Expr::Path(p) = &*call.func
            && let Some(seg) = p.path.segments.last()
        {
            self.seen_calls.push(seg.ident.to_string());
        }
        self.walk_expr_default(expr, ctx);
    }
}

#[test]
fn macro_expanding_walker_respects_depth_cap_and_balanced_scopes() {
    let src = r#"
    macro_rules! inner {
        ($e:expr) => { { deep_sink(); $e } };
    }
    macro_rules! outer {
        ($e:expr) => { { mid_sink(); inner!($e) } };
    }
    pub fn entry() {
        outer!(leaf_sink());
    }
    "#;
    let parsed = ParsedSource::parse(src).expect("parse nested macros");
    let body = parsed.fn_body("entry").expect("entry body");

    let mut depth0 = CountingMacroWalker {
        parsed: &parsed,
        config: MacroExpandConfig::new(0),
        macro_depth: 0,
        seen_calls: Vec::new(),
        scope_enters: 0,
        scope_exits: 0,
    };
    depth0.walk_block(body.block(), ());
    assert!(depth0.seen_calls.is_empty());
    assert_eq!(depth0.scope_enters, depth0.scope_exits);
    assert!(depth0.scope_enters > 0);

    let mut depth4 = CountingMacroWalker {
        parsed: &parsed,
        config: MacroExpandConfig::default(),
        macro_depth: 0,
        seen_calls: Vec::new(),
        scope_enters: 0,
        scope_exits: 0,
    };
    depth4.walk_block(body.block(), ());
    assert!(depth4.seen_calls.contains(&"mid_sink".to_string()));
    assert!(depth4.seen_calls.contains(&"deep_sink".to_string()));
    assert!(depth4.seen_calls.contains(&"leaf_sink".to_string()));
    assert_eq!(depth4.scope_enters, depth4.scope_exits);
}

#[test]
fn unwrap_closure_expr_handles_all_wrappers_and_options() {
    let cases = [
        "|x: u8| x",
        "(&(|x: u8| x))",
        "(|x: u8| x) as fn(u8) -> u8",
        "Some(|x: u8| x)",
        "Ok(|x: u8| x)",
        "Box::new(&((|x: u8| x) as fn(u8) -> u8))",
    ];
    for case in cases {
        let expr: Expr = syn::parse_str(case).expect("parse closure expr");
        assert!(
            unwrap_closure_expr(&expr).is_some(),
            "unwrap_closure_expr must unwrap `{case}`"
        );
    }

    let wrapped_some: Expr = syn::parse_str("Some(|x: u8| x)").expect("parse Some");
    assert!(
        unwrap_closure_expr_with_options(&wrapped_some, UnwrapClosureOptions::PARENS_ONLY)
            .is_none(),
        "PARENS_ONLY must not unwrap Some(...)"
    );
}

#[test]
fn public_count_calls_in_block_counts_direct_calls() {
    let parsed = ParsedSource::parse(
        r#"
        pub fn sample() {
            target();
            if true { target(); }
            other();
        }
        "#,
    )
    .expect("parse sample");
    let body = parsed.fn_body("sample").expect("sample body");
    assert_eq!(count_calls_in_block(body.block(), "target"), 2);
}
