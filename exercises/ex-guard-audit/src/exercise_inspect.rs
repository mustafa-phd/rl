//! فاحص بنية التمارين عبر `syn` 2 AST لاستبدال ماسحات البايثون للـ stubs و`impl` و`trait`
//! والرموز العلوية وفك تهريب السلاسل النصية (`raw`, `str`, `concat!`, `format!`).

mod helpers;
use helpers::*;

use std::collections::BTreeSet;
use std::sync::Arc;

use syn::spanned::Spanned;
use syn::{Block, Expr, ImplItem, Item, Lit, Macro, Pat, Stmt, TraitItem, Visibility};

use crate::cfg_test_spans::collect_cfg_test_spans_and_lines;
use crate::security_audit::is_ct_equality_helper_name;
use ex_ast_core::ast::ParsedSource;
use ex_ast_core::ast::walker::AstTraversalKernel;
use ex_ast_core::shared::{ident_to_owned, with_raw_ident};

/// سلسلة نصية مستخرجة ومفكوكة التهريب من ملف تدريب أو اختبار.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrillStringCandidate {
    pub line: usize,
    pub kind: &'static str,
    pub value: String,
    pub binding: Option<Arc<str>>,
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
    let line_starts = compute_line_starts(raw_src);
    let (cfg_test_spans, inline_cfg_test_lines, has_test_attr) =
        collect_cfg_test_spans_and_lines(raw_src, parsed.file());
    let items = &parsed.file().items;

    let mut collector = ExerciseCollector::new(raw_src, &line_starts);
    collector.collect_top_level_stubs(items);
    collector.collect_items(items);
    collector.into_inspection(cfg_test_spans, inline_cfg_test_lines, has_test_attr)
}

struct ExerciseCollector<'a> {
    raw_src: &'a str,
    line_starts: &'a [usize],
    todo_free: BTreeSet<String>,
    free_fns: BTreeSet<String>,
    todo_impl: BTreeSet<(String, String)>,
    impl_methods: BTreeSet<(String, String)>,
    todo_trait: BTreeSet<(String, String)>,
    trait_methods: BTreeSet<(String, String)>,
    top_symbols: BTreeSet<String>,
    ct_eq_defs: Vec<(String, usize)>,
    string_candidates: Vec<DrillStringCandidate>,
    current_binding: Option<Arc<str>>,
}

impl<'a> ExerciseCollector<'a> {
    fn new(raw_src: &'a str, line_starts: &'a [usize]) -> Self {
        Self {
            raw_src,
            line_starts,
            todo_free: BTreeSet::new(),
            free_fns: BTreeSet::new(),
            todo_impl: BTreeSet::new(),
            impl_methods: BTreeSet::new(),
            todo_trait: BTreeSet::new(),
            trait_methods: BTreeSet::new(),
            top_symbols: BTreeSet::new(),
            ct_eq_defs: Vec::new(),
            string_candidates: Vec::new(),
            current_binding: None,
        }
    }

    fn into_inspection(
        mut self,
        cfg_test_spans: Vec<(usize, usize)>,
        inline_cfg_test_lines: usize,
        has_test_attr: bool,
    ) -> ExerciseInspection {
        for fn_name in &self.free_fns {
            self.top_symbols.insert(fn_name.to_owned());
        }
        ExerciseInspection {
            todo_free_fns: self.todo_free.into_iter().collect(),
            free_fns: self.free_fns.into_iter().collect(),
            todo_impl_methods: self.todo_impl.into_iter().collect(),
            impl_methods: self.impl_methods.into_iter().collect(),
            todo_trait_methods: self.todo_trait.into_iter().collect(),
            trait_methods: self.trait_methods.into_iter().collect(),
            top_level_symbols: self.top_symbols.into_iter().collect(),
            ct_eq_defs: self.ct_eq_defs,
            string_candidates: self.string_candidates,
            cfg_test_spans,
            inline_cfg_test_lines,
            has_test_attr,
        }
    }

    fn with_binding(&mut self, next: Option<Arc<str>>, f: impl FnOnce(&mut Self)) {
        let prev = std::mem::replace(&mut self.current_binding, next);
        f(self);
        self.current_binding = prev;
    }

    fn collect_top_level_stubs(&mut self, items: &[Item]) {
        for item in items {
            match item {
                Item::Fn(f) => {
                    if matches!(f.vis, Visibility::Public(_))
                        && block_is_unsolved_stub(&f.block, self.raw_src, self.line_starts)
                    {
                        self.todo_free.insert(ident_to_owned(&f.sig.ident));
                    }
                }
                Item::Impl(imp) => {
                    if let Some(target) = extract_type_ident(&imp.self_ty) {
                        for ii in &imp.items {
                            if let ImplItem::Fn(m) = ii
                                && block_is_unsolved_stub(&m.block, self.raw_src, self.line_starts)
                            {
                                self.todo_impl
                                    .insert((target.to_string(), ident_to_owned(&m.sig.ident)));
                            }
                        }
                    }
                }
                Item::Trait(tr) => {
                    for ti in &tr.items {
                        if let TraitItem::Fn(m) = ti
                            && let Some(blk) = &m.default
                            && block_is_unsolved_stub(blk, self.raw_src, self.line_starts)
                        {
                            self.todo_trait
                                .insert((ident_to_owned(&tr.ident), ident_to_owned(&m.sig.ident)));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn record_ct_eq_if_applicable(&mut self, attrs: &[syn::Attribute], ident: &syn::Ident) {
        let is_test = attrs
            .iter()
            .any(|a| a.path().segments.last().is_some_and(|s| s.ident == "test"));
        if !is_test {
            with_raw_ident(ident, |name| {
                if is_ct_equality_helper_name(name) {
                    self.ct_eq_defs
                        .push((name.to_owned(), ident.span().start().line));
                }
            });
        }
    }

    fn collect_items(&mut self, items: &[Item]) {
        for item in items {
            self.collect_item(item);
        }
    }

    fn collect_item(&mut self, item: &Item) {
        match item {
            Item::Fn(f) => {
                self.record_ct_eq_if_applicable(&f.attrs, &f.sig.ident);
                with_raw_ident(&f.sig.ident, |name| {
                    if !self.free_fns.contains(name) {
                        self.free_fns.insert(name.to_owned());
                    }
                });
                self.with_binding(None, |this| this.walk_block(&f.block, ()));
            }
            Item::Struct(st) => {
                self.top_symbols.insert(ident_to_owned(&st.ident));
            }
            Item::Enum(en) => {
                self.top_symbols.insert(ident_to_owned(&en.ident));
            }
            Item::Trait(tr) => {
                for ti in &tr.items {
                    if let TraitItem::Fn(m) = ti
                        && let Some(blk) = &m.default
                    {
                        self.trait_methods
                            .insert((ident_to_owned(&tr.ident), ident_to_owned(&m.sig.ident)));
                        self.with_binding(None, |this| this.walk_block(blk, ()));
                    }
                }
                self.top_symbols.insert(ident_to_owned(&tr.ident));
            }
            Item::Impl(imp) => self.collect_impl_item(imp),
            Item::Mod(m) => {
                if let Some((_, inner)) = &m.content {
                    self.collect_items(inner);
                }
            }
            Item::Const(c) => {
                let bname: Arc<str> = Arc::from(ident_to_owned(&c.ident));
                self.with_binding(Some(bname), |this| this.walk_expr(&c.expr, ()));
            }
            Item::Static(s) => {
                let bname: Arc<str> = Arc::from(ident_to_owned(&s.ident));
                self.with_binding(Some(bname), |this| this.walk_expr(&s.expr, ()));
            }
            _ => {}
        }
    }

    fn collect_impl_item(&mut self, imp: &syn::ItemImpl) {
        let target_opt = extract_type_ident(&imp.self_ty);
        let trait_opt = imp
            .trait_
            .as_ref()
            .and_then(|(_, p, _)| p.segments.last().map(|s| &s.ident));
        for ii in &imp.items {
            if let ImplItem::Fn(m) = ii {
                self.record_ct_eq_if_applicable(&m.attrs, &m.sig.ident);
                with_raw_ident(&m.sig.ident, |mname| {
                    if let Some(target) = target_opt {
                        self.impl_methods
                            .insert((ident_to_owned(target), mname.to_owned()));
                    }
                    if let Some(tname) = trait_opt {
                        self.trait_methods
                            .insert((ident_to_owned(tname), mname.to_owned()));
                    }
                });
                self.with_binding(None, |this| this.walk_block(&m.block, ()));
            }
        }
    }
}

impl<'ast> AstTraversalKernel<'ast> for ExerciseCollector<'_> {
    type Ctx = ();

    fn visit_stmt(&mut self, stmt: &'ast Stmt, _ctx: (), _is_tail: bool) {
        match stmt {
            Stmt::Item(item) => {
                self.with_binding(None, |this| this.collect_item(item));
            }
            Stmt::Local(l) => {
                let bn = pat_binding_name(&l.pat);
                if let Some(init) = &l.init {
                    if bn.is_some() {
                        self.with_binding(bn, |this| this.visit_expr(&init.expr, ()));
                    } else {
                        self.visit_expr(&init.expr, ());
                    }
                    if let Some((_, div)) = &init.diverge {
                        self.visit_expr(div, ());
                    }
                }
            }
            Stmt::Expr(expr, _) => self.visit_expr(expr, ()),
            Stmt::Macro(m) => self.visit_macro(&m.mac, ()),
        }
    }

    fn visit_expr(&mut self, expr: &'ast Expr, _ctx: ()) {
        match expr {
            Expr::ForLoop(fl) => {
                let bn = pat_binding_name(&fl.pat);
                if bn.is_some() {
                    self.with_binding(bn, |this| this.visit_expr(&fl.expr, ()));
                } else {
                    self.visit_expr(&fl.expr, ());
                }
                self.with_binding(None, |this| this.visit_block(&fl.body, ()));
            }
            Expr::While(w) => {
                self.visit_expr(&w.cond, ());
                self.with_binding(None, |this| this.visit_block(&w.body, ()));
            }
            Expr::Loop(l) => {
                self.with_binding(None, |this| this.visit_block(&l.body, ()));
            }
            Expr::Macro(m) => self.visit_macro(&m.mac, ()),
            Expr::Lit(el) => {
                if let Lit::Str(ls) = &el.lit {
                    let line = ls.span().start().line;
                    let kind = if lit_str_is_raw(ls, self.raw_src) {
                        "raw"
                    } else {
                        "str"
                    };
                    self.string_candidates.push(DrillStringCandidate {
                        line,
                        kind,
                        value: ls.value(),
                        binding: self.current_binding.as_ref().map(Arc::clone),
                    });
                }
            }
            _ => self.walk_expr_default(expr, ()),
        }
    }

    fn visit_macro(&mut self, mac: &'ast Macro, _ctx: ()) {
        collect_macro_strings(
            mac,
            self.raw_src,
            self.current_binding.as_ref(),
            &mut self.string_candidates,
        );
    }
}
