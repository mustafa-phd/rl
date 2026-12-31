//! فاحص بنية التمارين عبر `syn` 2 AST لاستبدال ماسحات البايثون للـ stubs و`impl` و`trait`
//! والرموز العلوية وفك تهريب السلاسل النصية (`raw`, `str`, `concat!`, `format!`).

mod helpers;
use helpers::*;

use std::collections::BTreeSet;

use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Lit, Macro, Pat, Stmt, TraitItem, Visibility};

use crate::cfg_test_spans::collect_cfg_test_spans_and_lines;
use crate::security_audit::is_ct_equality_helper_name;
use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::walker::{AstEvent, WalkAction, walk_block_prunable, walk_expr_prunable};
use ex_ast_core::shared::ident_to_owned;

/// سلسلة نصية مستخرجة ومفكوكة التهريب من ملف تدريب أو اختبار.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillStringCandidate {
    pub line: usize,
    pub kind: &'static str,
    pub value: String,
    pub binding: Option<String>,
}

/// نتيجة فحص بنية التمارين لملف أو مقطع Rust 2024 واحد.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExerciseInspection {
    pub todo_free_fns: Vec<String>,
    pub free_fns: Vec<String>,
    pub todo_impl_methods: Vec<(String, String)>,
    pub impl_methods: Vec<(String, String)>,
    pub todo_trait_methods: Vec<(String, String)>,
    pub trait_methods: Vec<(String, String)>,
    pub top_level_symbols: Vec<String>,
    pub ct_eq_defs: Vec<(String, usize)>,
    pub string_candidates: Vec<DrillStringCandidate>,
    pub cfg_test_spans: Vec<(usize, usize)>,
    pub inline_cfg_test_lines: usize,
    pub has_test_attr: bool,
}

/// يفحص شجرة [`ParsedSource`] والنص الخام ويعيد [`ExerciseInspection`] حتميًا ومرتبًا.
#[must_use]
pub fn inspect_exercise_ast(raw_src: &str, parsed: &ParsedSource) -> ExerciseInspection {
    let mut todo_free = BTreeSet::new();
    let mut free_fns = BTreeSet::new();
    let mut todo_impl = BTreeSet::new();
    let mut impl_methods = BTreeSet::new();
    let mut todo_trait = BTreeSet::new();
    let mut trait_methods = BTreeSet::new();
    let mut top_symbols = BTreeSet::new();
    let mut ct_eq_defs: Vec<(String, usize)> = Vec::new();
    let mut string_candidates: Vec<DrillStringCandidate> = Vec::new();

    let line_starts = compute_line_starts(raw_src);
    let (cfg_test_spans, inline_cfg_test_lines, has_test_attr) =
        collect_cfg_test_spans_and_lines(raw_src, parsed.file());
    let items = &parsed.file().items;

    // 1. Top-level items only (depth == 0) for todo_*_fns/methods
    for item in items {
        match item {
            Item::Fn(f) => {
                if matches!(f.vis, Visibility::Public(_))
                    && block_is_unsolved_stub(&f.block, raw_src, &line_starts)
                {
                    todo_free.insert(ident_to_owned(&f.sig.ident));
                }
            }
            Item::Impl(imp) => {
                if let Some(target) = extract_type_ident(&imp.self_ty) {
                    for ii in &imp.items {
                        if let ImplItem::Fn(m) = ii
                            && block_is_unsolved_stub(&m.block, raw_src, &line_starts)
                        {
                            todo_impl.insert((target.to_string(), ident_to_owned(&m.sig.ident)));
                        }
                    }
                }
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                        && block_is_unsolved_stub(blk, raw_src, &line_starts)
                    {
                        todo_trait
                            .insert((ident_to_owned(&tr.ident), ident_to_owned(&m.sig.ident)));
                    }
                }
            }
            _ => {}
        }
    }

    // 2. Recursive collection across all nested items (mods, blocks, etc.)
    collect_recursive(
        items,
        raw_src,
        &mut free_fns,
        &mut impl_methods,
        &mut trait_methods,
        &mut top_symbols,
        &mut ct_eq_defs,
        &mut string_candidates,
    );

    for fn_name in &free_fns {
        top_symbols.insert(fn_name.to_owned());
    }

    ExerciseInspection {
        todo_free_fns: todo_free.into_iter().collect(),
        free_fns: free_fns.into_iter().collect(),
        todo_impl_methods: todo_impl.into_iter().collect(),
        impl_methods: impl_methods.into_iter().collect(),
        todo_trait_methods: todo_trait.into_iter().collect(),
        trait_methods: trait_methods.into_iter().collect(),
        top_level_symbols: top_symbols.into_iter().collect(),
        ct_eq_defs,
        string_candidates,
        cfg_test_spans,
        inline_cfg_test_lines,
        has_test_attr,
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_recursive(
    items: &[Item],
    raw_src: &str,
    free_fns: &mut BTreeSet<String>,
    impl_methods: &mut BTreeSet<(String, String)>,
    trait_methods: &mut BTreeSet<(String, String)>,
    top_symbols: &mut BTreeSet<String>,
    ct_eq_defs: &mut Vec<(String, usize)>,
    string_candidates: &mut Vec<DrillStringCandidate>,
) {
    for item in items {
        match item {
            Item::Fn(f) => {
                ex_ast_core::shared::with_raw_ident(&f.sig.ident, |name| {
                    let is_test = f
                        .attrs
                        .iter()
                        .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"));
                    if !is_test && is_ct_equality_helper_name(name) {
                        ct_eq_defs.push((name.to_owned(), f.sig.ident.span().start().line));
                    }
                    if !free_fns.contains(name) {
                        free_fns.insert(name.to_owned());
                    }
                });
                collect_block_items_and_strings(
                    &f.block,
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                );
            }
            Item::Struct(st) => {
                top_symbols.insert(ex_ast_core::shared::ident_to_owned(&st.ident));
            }
            Item::Enum(en) => {
                top_symbols.insert(ex_ast_core::shared::ident_to_owned(&en.ident));
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        trait_methods.insert((
                            ex_ast_core::shared::ident_to_owned(&tr.ident),
                            ex_ast_core::shared::ident_to_owned(&m.sig.ident),
                        ));
                        collect_block_items_and_strings(
                            blk,
                            raw_src,
                            free_fns,
                            impl_methods,
                            trait_methods,
                            top_symbols,
                            ct_eq_defs,
                            string_candidates,
                        );
                    }
                }
                top_symbols.insert(ex_ast_core::shared::ident_to_owned(&tr.ident));
            }
            Item::Impl(imp) => {
                let target_opt = extract_type_ident(&imp.self_ty);
                let trait_opt = imp
                    .trait_
                    .as_ref()
                    .and_then(|(_, p, _)| p.segments.last().map(|s| &s.ident));
                for ii in &imp.items {
                    if let ImplItem::Fn(m) = ii {
                        ex_ast_core::shared::with_raw_ident(&m.sig.ident, |mname| {
                            let is_test = m.attrs.iter().any(|a| {
                                a.path().segments.last().is_some_and(|s| s.ident == "test")
                            });
                            if !is_test && is_ct_equality_helper_name(mname) {
                                ct_eq_defs
                                    .push((mname.to_owned(), m.sig.ident.span().start().line));
                            }
                            if let Some(target) = target_opt {
                                impl_methods.insert((ident_to_owned(target), mname.to_owned()));
                            }
                            if let Some(tname) = trait_opt {
                                trait_methods.insert((ident_to_owned(tname), mname.to_owned()));
                            }
                        });
                        collect_block_items_and_strings(
                            &m.block,
                            raw_src,
                            free_fns,
                            impl_methods,
                            trait_methods,
                            top_symbols,
                            ct_eq_defs,
                            string_candidates,
                        );
                    }
                }
            }
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    collect_recursive(
                        inner,
                        raw_src,
                        free_fns,
                        impl_methods,
                        trait_methods,
                        top_symbols,
                        ct_eq_defs,
                        string_candidates,
                    );
                }
            }
            Item::Const(c) => {
                ex_ast_core::shared::with_raw_ident(&c.ident, |bname| {
                    collect_expr_strings(&c.expr, raw_src, Some(bname), string_candidates);
                });
            }
            Item::Static(s) => {
                ex_ast_core::shared::with_raw_ident(&s.ident, |bname| {
                    collect_expr_strings(&s.expr, raw_src, Some(bname), string_candidates);
                });
            }
            _ => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_block_items_and_strings(
    block: &Block,
    raw_src: &str,
    free_fns: &mut BTreeSet<String>,
    impl_methods: &mut BTreeSet<(String, String)>,
    trait_methods: &mut BTreeSet<(String, String)>,
    top_symbols: &mut BTreeSet<String>,
    ct_eq_defs: &mut Vec<(String, usize)>,
    string_candidates: &mut Vec<DrillStringCandidate>,
) {
    for stmt in &block.stmts {
        match stmt {
            Stmt::Local(loc) => {
                let bname = pat_binding_name(&loc.pat);
                if let Some(init) = &loc.init {
                    collect_expr_strings(&init.expr, raw_src, bname.as_deref(), string_candidates);
                    if let Some((_, div)) = &init.diverge {
                        collect_expr_strings(div, raw_src, bname.as_deref(), string_candidates);
                    }
                }
            }
            Stmt::Expr(expr, _) => {
                collect_expr_strings(expr, raw_src, None, string_candidates);
                ex_ast_core::ast::walker::collect_nested_items_in_expr(expr, |it| {
                    collect_recursive(
                        std::slice::from_ref(it),
                        raw_src,
                        free_fns,
                        impl_methods,
                        trait_methods,
                        top_symbols,
                        ct_eq_defs,
                        string_candidates,
                    );
                });
            }
            Stmt::Macro(m) => {
                collect_macro_strings(&m.mac, raw_src, None, string_candidates);
            }
            Stmt::Item(item) => {
                collect_recursive(
                    std::slice::from_ref(item),
                    raw_src,
                    free_fns,
                    impl_methods,
                    trait_methods,
                    top_symbols,
                    ct_eq_defs,
                    string_candidates,
                );
            }
        }
    }
}

fn collect_block_strings(
    block: &Block,
    raw_src: &str,
    binding: Option<&str>,
    out: &mut Vec<DrillStringCandidate>,
) {
    let _ = walk_block_prunable(block, true, |ev, _| match ev {
        AstEvent::Stmt(Stmt::Item(_)) => WalkAction::SkipChildren,
        AstEvent::Stmt(Stmt::Local(l)) => {
            let bn = pat_binding_name(&l.pat);
            if let Some(init) = &l.init {
                collect_expr_strings(&init.expr, raw_src, bn.as_deref().or(binding), out);
                if let Some((_, div)) = &init.diverge {
                    collect_expr_strings(div, raw_src, binding, out);
                }
            }
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::ForLoop(fl)) => {
            let bn = pat_binding_name(&fl.pat);
            collect_expr_strings(&fl.expr, raw_src, bn.as_deref().or(binding), out);
            collect_block_strings(&fl.body, raw_src, None, out);
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::While(w)) => {
            collect_expr_strings(&w.cond, raw_src, binding, out);
            collect_block_strings(&w.body, raw_src, None, out);
            WalkAction::SkipChildren
        }
        AstEvent::Expr(Expr::Loop(l)) => {
            collect_block_strings(&l.body, raw_src, None, out);
            WalkAction::SkipChildren
        }
        AstEvent::Macro(m) => {
            collect_macro_strings(m, raw_src, binding, out);
            WalkAction::SkipChildren
        }
        AstEvent::ExprLit(el) => {
            if let Lit::Str(ls) = &el.lit {
                let line = ls.span().start().line;
                let kind = if lit_str_is_raw(ls, raw_src) {
                    "raw"
                } else {
                    "str"
                };
                out.push(DrillStringCandidate {
                    line,
                    kind,
                    value: ls.value(),
                    binding: binding.map(ToOwned::to_owned),
                });
            }
            WalkAction::SkipChildren
        }
        _ => WalkAction::Continue,
    });
}
